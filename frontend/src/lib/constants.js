import { DatabaseZap, CodeXml, ShieldCheck, Cookie, FileWarning } from 'lucide-react'

export const modules = [
  { id: 'sqli', name: 'SQL Injection', subtitle: 'Database input handling', icon: DatabaseZap, color: 'violet', implemented: true, status: 'Implemented: boolean-based auth-bypass test on POST /login' },
  { id: 'xss', name: 'Reflected, Stored and DOM-Based XSS', subtitle: 'Unsafe browser output', icon: CodeXml, color: 'green', implemented: true, status: 'Implemented: browser-verified /search?q, /comments and /dom-xss tests' },
  { id: 'headers', name: 'Security Headers', subtitle: 'HTTP response safeguards', icon: ShieldCheck, color: 'blue', implemented: true, status: 'Implemented: checks / and /login for missing baseline security headers' },
  { id: 'cookies', name: 'Cookie Security', subtitle: 'Session cookie attributes', icon: Cookie, color: 'amber', implemented: false, status: 'Not implemented' },
  { id: 'files', name: 'Sensitive Resources', subtitle: 'Accidentally exposed files', icon: FileWarning, color: 'rose', implemented: true, status: 'Implemented: checks a fixed list of commonly leaked file names (.env, backups, configs, VCS metadata)' },
]
export const seedDemoTargets = [
  { id: 'demo-a', name: 'Test Website A', url: 'http://localhost:5001', environment: 'Vulnerable / secure mix', created_at: new Date().toISOString() },
  { id: 'demo-b', name: 'Test Website B', url: 'http://localhost:5002', environment: 'Vulnerable / secure mix', created_at: new Date().toISOString() },
]
export const formatDate = (value) => value ? new Date(value).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' }) : '—'
export const shortHost = (url) => { try { return new URL(url).host } catch { return url } }
