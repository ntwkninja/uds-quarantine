export type PackageRow = {
  namespace: string
  package: string
  namespaceUID: string
  packageUID: string
  quarantine: boolean
  reason: string
  phase: 'Ready' | 'Pending' | 'Policies applied' | 'Released' | 'Error'
  message?: string
}

export async function listPackages() {
  const response = await fetch('/api/packages')
  if (!response.ok || response.redirected) throw new Error('Package status unavailable. Sign in again if needed.')
  return (await response.json()) as PackageRow[]
}

export async function setQuarantine(row: PackageRow, quarantine: boolean, reason: string) {
  const path = '/api/packages/' + encodeURIComponent(row.namespace) + '/' + encodeURIComponent(row.package)
  const response = await fetch(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ namespaceUID: row.namespaceUID, packageUID: row.packageUID, quarantine, reason }),
    redirect: 'error',
  })
  if (!response.ok) throw new Error((await response.text()).trim() || 'Request failed.')
}
