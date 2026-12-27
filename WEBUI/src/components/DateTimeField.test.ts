import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { clock } from '../format'
import { nextTick } from 'vue'
import DateTimeField from './DateTimeField.vue'

// The datetime.* texts live in the i18n files; the key is enough here.
vi.mock('../i18n', async (orig) => ({ ...(await orig<typeof import('../i18n')>()), t: (key: string) => key }))

afterEach(() => Object.assign(clock, { date: 'ymd', time: '24h' }))

const type = async (input: ReturnType<ReturnType<typeof mount>['find']>, text: string) => {
  await input.setValue(text)
  await input.trigger('change')
}
const last = (w: ReturnType<typeof mount>) => w.emitted('update:modelValue')!.at(-1)![0]

describe('DateTimeField', () => {
  it('reads 12-hour text into HH:MM', async () => {
    clock.time = '12h'
    const w = mount(DateTimeField, { props: { type: 'time', modelValue: '' } })
    await type(w.find('input'), '2:30 pm')
    expect(last(w)).toBe('14:30')
  })

  it('shows the model in the chosen format, and round-trips a dmy date', async () => {
    clock.date = 'dmy'
    const w = mount(DateTimeField, { props: { type: 'date', modelValue: '2026-12-22' } })
    const input = w.find('input')
    expect((input.element as HTMLInputElement).value).toBe('22.12.2026')
    expect(input.attributes('placeholder')).toBe('DD.MM.YYYY')
    await type(input, '5.1.2027')
    expect(last(w)).toBe('2027-01-05')
  })

  it('sets a validity message on a bad entry and sends an empty value', async () => {
    const w = mount(DateTimeField, { props: { type: 'time', modelValue: '08:00' } })
    const input = w.find('input')
    await type(input, '25:00')
    expect(last(w)).toBe('')
    expect((input.element as HTMLInputElement).validationMessage).not.toBe('')
    await type(input, '9:00')
    expect(last(w)).toBe('09:00')
    expect((input.element as HTMLInputElement).validationMessage).toBe('')
  })

  it('refuses a day before min', async () => {
    const w = mount(DateTimeField, { props: { type: 'date', modelValue: '', min: '2026-12-22' } })
    const input = w.find('input')
    await type(input, '2026-12-21')
    expect((input.element as HTMLInputElement).validationMessage).not.toBe('')
    await type(input, '2026-12-22')
    expect((input.element as HTMLInputElement).validationMessage).toBe('')
  })

  it('checks the day again when min changes', async () => {
    const w = mount(DateTimeField, { props: { type: 'date', modelValue: '2026-12-10', min: '2026-12-20' } })
    const el = w.find('input').element as HTMLInputElement
    expect(el.validationMessage).not.toBe('')
    await w.setProps({ min: '2026-12-05' })
    await nextTick()
    expect(el.validationMessage).toBe('')
  })

  it('shows how it understood a time without AM or PM', async () => {
    clock.time = '12h'
    const w = mount(DateTimeField, { props: { type: 'time', modelValue: '' } })
    await type(w.find('input'), '2:00')
    expect(last(w)).toBe('02:00')
    expect((w.find('input').element as HTMLInputElement).value).toMatch(/AM$/i)
  })

  it('keeps the native datetime-local format and passes id and required to the first input', async () => {
    const w = mount(DateTimeField, { props: { type: 'datetime-local', modelValue: '2026-12-22T14:05' }, attrs: { id: 'x', required: '' } })
    const [day, time] = w.findAll('input')
    expect(day.attributes('id')).toBe('x')
    expect(time.attributes('id')).toBeUndefined()
    expect((time.element as HTMLInputElement).value).toBe('14:05')
    await type(time, '1630')
    expect(last(w)).toBe('2026-12-22T16:30')
  })
})
