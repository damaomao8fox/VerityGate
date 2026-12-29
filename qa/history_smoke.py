"""Run against a fresh, isolated local test server with Edge available."""
import sys
from playwright.sync_api import expect, sync_playwright


def check(page, url):
    page.goto(url)
    samples = page.locator('.project-row').filter(has_text='内置样例')
    modal = page.locator('dialog[aria-labelledby="dialog-title"]')
    samples.click()
    modal.locator('input[value="good"]').check()
    modal.get_by_text('返回').click()
    samples.click()
    expect(modal).to_be_visible()
    for fixture in ('faulty', 'good'):
        modal.locator(f'input[value="{fixture}"]').check()
    modal.locator('button[type=submit]').click()
    cards = page.locator('.history-entry')
    expect(cards).to_have_count(2)
    samples.click()
    expect(modal).to_be_visible()
    page.keyboard.press('Escape')
    records = page.request.get(url + 'api/runs').json()
    assert sorted(x['fixture'] for x in records) == ['faulty','good']
    for _ in range(160):
        records = page.request.get(url + 'api/runs').json()
        if all(x['status'] not in ('RUNNING','QUEUED') for x in records):
            break
        page.wait_for_timeout(500)
    assert {x['fixture']:x['status'] for x in records} == {'good':'PASS','faulty':'FAIL'}
    expect(cards.locator('.run-card-badge')).to_have_text(['通过','失败'],timeout=6000)
    cards.first.locator('.record-menu').click()
    page.locator('#record-name').fill('回归检查 01')
    page.get_by_text('保存名称',exact=True).click()
    expect(cards.first.locator('strong')).to_have_text('回归检查 01')
    page.reload()
    expect(cards.first.locator('strong')).to_have_text('回归检查 01')
    cards.first.locator('.run-card').click()
    cards.first.locator('.record-menu').click()
    page.get_by_text('删除记录',exact=True).click()
    page.get_by_text('确认删除',exact=True).click()
    expect(cards).to_have_count(1)
    page.reload()
    expect(cards).to_have_count(1)
    assert page.request.get(url+'api/runs/'+records[0]['id']).status == 404
    print('history UI PASS')


if __name__ == '__main__':
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel='msedge')
        check(browser.new_page(),sys.argv[1].rstrip('/')+'/')
        browser.close()
