import { afterEach, expect, it, vi } from 'vitest'
import { listPackages, setQuarantine, type PackageRow } from './api'

const row: PackageRow = {
  namespace: 'fixture', package: 'app', namespaceUID: 'namespace-uid', packageUID: 'package-uid',
  quarantine: false, reason: '', phase: 'Ready',
}

afterEach(() => vi.unstubAllGlobals())

it('submits the listed identity and the desired state', async () => {
  const request = vi.fn().mockResolvedValue(new Response(null, { status: 202 }))
  vi.stubGlobal('fetch', request)
  await setQuarantine(row, true, 'Review alert')
  expect(request).toHaveBeenCalledWith('/api/packages/fixture/app', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespaceUID: 'namespace-uid', packageUID: 'package-uid', quarantine: true, reason: 'Review alert' }),
    redirect: 'error',
  })
})

it('rejects a redirected package response and reports request conflicts', async () => {
  const request = vi.fn().mockResolvedValueOnce({ ok: true, redirected: true })
    .mockResolvedValueOnce(new Response('package identity changed', { status: 409 }))
  vi.stubGlobal('fetch', request)
  await expect(listPackages()).rejects.toThrow('Sign in again')
  await expect(setQuarantine(row, false, 'Reviewed')).rejects.toThrow('package identity changed')
})
