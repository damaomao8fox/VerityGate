"""Exercise batch retry and saved history in a fresh, offline local workbench."""
import argparse
from contextlib import nullcontext
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def check(page, url):
    target = urlsplit(url)
    if (target.scheme != 'http' or target.hostname not in ('127.0.0.1', 'localhost')
            or target.username or target.password or target.path not in ('', '/')
            or target.query or target.fragment):
        raise ValueError('Use a disposable loopback workbench, not a remote or shared service.')
    origin = f'{target.scheme}://{target.netloc}'
    runs_url = origin + '/api/runs'

    def get_json(path):
        response = page.request.get(path)
        assert response.ok, (path, response.status)
        return response.json()

    # Never create or delete a run on an already-used workbench.
    if (get_json(origin + '/api/health').get('live_configured') is not False
            or get_json(runs_url) != [] or get_json(origin + '/api/projects') != []):
        raise ValueError('History smoke requires a fresh empty workbench with live models off.')
    page.goto(origin)
    samples = page.locator('.project-row').filter(has_text='内置样例')
    modal = page.get_by_role('dialog', name='新建验收')
    samples.click()
    modal.locator('input[value="good"]').check()
    modal.get_by_text('返回').click()
    samples.click()
    expect(modal).to_be_visible()
    for fixture in ('faulty', 'good'):
        modal.locator(f'input[value="{fixture}"]').check()
    modal.locator('input[value="mock"]').check()
    attempts = []

    def fail_second_post(route):
        if route.request.method != 'POST':
            return route.continue_()
        payload = route.request.post_data_json
        assert payload['model_mode'] == 'mock'
        attempts.append(payload['fixture'])
        if len(attempts) == 2:
            return route.fulfill(status=503, json={'detail': 'QA: temporary batch failure'})
        route.continue_()

    # The first POST reaches the actual server; the second is rejected before creation.
    page.route(runs_url, fail_second_post)
    try:
        modal.locator('button[type=submit]').click()
        expect(modal.get_by_role('alert')).to_contain_text('仅重试剩余样例', timeout=15000)
        assert len(attempts) == 2 and set(attempts) == {'faulty', 'good'}, attempts
        first, retry = attempts
        initial = get_json(runs_url)
        assert len(initial) == 1 and initial[0]['fixture'] == first
        expect(modal.locator(f'input[value="{first}"]')).not_to_be_checked()
        expect(modal.locator(f'input[value="{retry}"]')).to_be_checked()
        modal.locator('button[type=submit]').click()
        expect(modal).not_to_be_visible()
        assert attempts == [first, retry, retry], attempts
    finally:
        page.unroute(runs_url, fail_second_post)

    cards = page.locator('.history-entry')
    expect(cards).to_have_count(2)
    samples.click()
    expect(modal).to_be_visible()
    page.keyboard.press('Escape')
    records = get_json(runs_url)
    assert sorted(x['fixture'] for x in records) == ['faulty', 'good']
    ids = {x['fixture']: x['id'] for x in records}
    assert ids[first] == initial[0]['id']
    good = cards.filter(has=page.get_by_title('标准样例', exact=True))
    faulty = cards.filter(has=page.get_by_title('缺陷样例', exact=True))
    expect(good.locator('.run-card-badge')).to_have_text('通过', timeout=90000)
    expect(faulty.locator('.run-card-badge')).to_have_text('失败', timeout=90000)
    assert {x['fixture']: x['status'] for x in get_json(runs_url)} == {'good': 'PASS', 'faulty': 'FAIL'}

    good.locator('.record-menu').click()
    page.locator('#record-name').fill('回归检查 01')
    page.get_by_text('保存名称', exact=True).click()
    named = cards.filter(has=page.get_by_title('回归检查 01', exact=True))
    expect(named.locator('strong')).to_have_text('回归检查 01')
    page.reload()
    expect(named.locator('strong')).to_have_text('回归检查 01')
    named.locator('.run-card').click()
    record_url = f"{runs_url}/{ids['good']}"
    evidence = page.locator('.screen-view img')
    expect(evidence).to_have_attribute('src', re.compile(r'^/api/runs/' + re.escape(ids['good']) + '/artifacts/'))
    evidence_url = origin + evidence.get_attribute('src')
    image = page.request.get(evidence_url)
    assert image.ok and image.body().startswith(b'\x89PNG\r\n\x1a\n')

    def request_delete():
        named.locator('.record-menu').click()
        page.get_by_text('删除记录', exact=True).click()

    request_delete()
    page.get_by_role('button', name='取消', exact=True).click()
    expect(cards).to_have_count(2)
    assert get_json(record_url)['id'] == ids['good']

    # Test how the UI handles a rejection. This is not an OS file-lock test.
    delete_url = record_url + '/history'
    page.route(delete_url, lambda route: route.fulfill(status=409, json={'detail': 'QA: evidence busy'}), times=1)
    request_delete()
    with page.expect_response(lambda r: r.url == delete_url and r.request.method == 'DELETE') as failed:
        page.get_by_text('确认删除', exact=True).click()
    assert failed.value.status == 409
    expect(page.get_by_role('dialog').get_by_role('alert')).to_contain_text('QA: evidence busy')
    expect(cards).to_have_count(2)
    assert get_json(record_url)['id'] == ids['good']
    after = page.request.get(evidence_url)
    assert after.ok and after.body() == image.body()
    page.get_by_role('button', name='取消', exact=True).click()
    page.reload()
    expect(cards).to_have_count(2)
    request_delete()
    with page.expect_response(lambda r: r.url == delete_url and r.request.method == 'DELETE') as deleted:
        page.get_by_text('确认删除', exact=True).click()
    assert deleted.value.ok
    expect(cards).to_have_count(1)
    page.reload()
    expect(faulty).to_have_count(1)
    assert page.request.get(record_url).status == 404
    assert [r['id'] for r in get_json(runs_url)] == [ids['faulty']]
    # Exercise the UI's 202 contract without a dishonest browser/server split:
    # let the backend actually commit the remaining synthetic deletion, then
    # override only the response that the browser sees. This does not lock files.
    last_url = f"{runs_url}/{ids['faulty']}"
    pending_message = '运行记录已删除，但证据文件尚未全部清理。释放文件占用并重启 VerityGate 后将重试。'

    def committed_with_cleanup_pending(route):
        assert route.request.method == 'DELETE'
        result = route.fetch()
        assert result.ok and result.json()['id'] == ids['faulty']
        route.fulfill(status=202, json={
            'id': ids['faulty'], 'cleanup_pending': True, 'message': pending_message,
        })

    page.route(last_url + '/history', committed_with_cleanup_pending, times=1)
    faulty.locator('.record-menu').click()
    page.get_by_text('删除记录', exact=True).click()
    with page.expect_response(lambda r: r.url == last_url + '/history' and r.request.method == 'DELETE') as pending:
        page.get_by_text('确认删除', exact=True).click()
    assert pending.value.status == 202
    expect(cards).to_have_count(0)
    expect(page.get_by_text(pending_message, exact=True)).to_be_visible()
    assert page.request.get(last_url).status == 404 and get_json(runs_url) == []
    # The real deletion left no pending files. Simulate one outstanding item on
    # the first health read only; refresh afterward must use the genuine zero.
    health_url = origin + '/api/health'
    def pending_health(route):
        live = route.fetch()
        body = live.json()
        assert live.ok and body['pending_history_cleanup_count'] == 0
        route.fulfill(status=200, json={**body, 'pending_history_cleanup_count': 1})
    page.route(health_url, pending_health, times=1)
    page.reload()
    expect(page.get_by_text('还没有运行记录。', exact=True)).to_be_visible()
    notice = page.get_by_role('status').filter(has_text='有 1 条已删除记录')
    expect(notice).to_be_visible()
    notice.get_by_role('button', name='刷新状态').click()
    expect(notice).not_to_be_visible()
    print('history UI PASS (batch retry, rename, cancel, rejected delete, success, cleanup pending)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url', nargs='?', help='Optional fresh, disposable loopback workbench URL')
    args = parser.parse_args()
    if args.url:
        server = nullcontext(None)
    else:
        from qa.failure_review_smoke import workbench_server
        server = workbench_server()
    with server as info, sync_playwright() as pw:
        url = args.url if args.url else f'http://127.0.0.1:{info[0].port}/'
        binary = os.environ.get('VERITYGATE_CHROMIUM_EXECUTABLE')
        options = {'executable_path': binary} if binary else {}
        if not binary and os.name == 'nt' and not Path(pw.chromium.executable_path).is_file():
            options['channel'] = 'msedge'
        browser = pw.chromium.launch(headless=True, **options)
        try:
            with browser.new_context(service_workers='block') as context:
                target = urlsplit(url)
                def loopback_only(route):
                    where = urlsplit(route.request.url)
                    if (where.scheme, where.netloc) == (target.scheme, target.netloc):
                        route.continue_()
                    else:
                        route.abort()
                context.route('**/*', loopback_only)
                check(context.new_page(), url)
        finally:
            browser.close()


if __name__ == '__main__':
    main()
