const form = document.querySelector('form')
const password = document.querySelector('#password')
const submit = form.querySelector('button')
const status = document.querySelector('#status')

// Matches the build envelope: TAV1, 12-byte nonce, 16-byte tag, then ciphertext.
let encrypted
async function loadPayload() {
  if (encrypted) return encrypted
  const response = await fetch('./site.bin', { credentials: 'omit', redirect: 'error' })
  if (!response.ok) throw new Error('Missing protected payload')
  const payload = new Uint8Array(await response.arrayBuffer())
  if (payload.length <= 32 || new TextDecoder().decode(payload.subarray(0, 4)) !== 'TAV1') {
    throw new Error('Invalid protected payload')
  }
  const content = new Uint8Array(payload.length - 16)
  content.set(payload.subarray(32))
  content.set(payload.subarray(16, 32), payload.length - 32)
  encrypted = { nonce: payload.slice(4, 16), format: payload.slice(0, 4), content }
  return encrypted
}

form.addEventListener('submit', async (event) => {
  event.preventDefault()
  if (submit.disabled) return
  const value = password.value.trim()
  if (!/^[\w-]{43}$/.test(value)) {
    status.textContent = 'Проверьте пароль и попробуйте ещё раз.'
    return
  }
  if (!globalThis.crypto?.subtle || !globalThis.DecompressionStream) {
    status.textContent = 'Откройте ссылку по HTTPS в актуальной версии браузера.'
    return
  }

  submit.disabled = true
  status.textContent = 'Открываем предпросмотр…'
  try {
    const { nonce, format, content } = await loadPayload()
    const bytes = Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/') + '='), ch => ch.charCodeAt(0))
    const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['decrypt'])
    bytes.fill(0)
    const compressed = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: format, tagLength: 128 },
      key,
      content,
    )
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'))
    const html = await new Response(stream).text()
    password.value = ''
    document.open()
    document.write(html)
    document.close()
  } catch (error) {
    status.textContent = error.name === 'OperationError'
      ? 'Пароль не подошёл. Проверьте его и попробуйте ещё раз.'
      : 'Предпросмотр сейчас недоступен. Попробуйте обновить страницу.'
  } finally {
    submit.disabled = false
  }
})
