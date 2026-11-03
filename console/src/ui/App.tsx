import {useCallback, useEffect, useMemo, useState} from 'react'
import {
  AlertIcon,
  CheckCircleFillIcon,
  MarkGithubIcon,
  OrganizationIcon,
  RepoIcon,
  SignInIcon,
  SignOutIcon,
  ThreeBarsIcon,
} from '@primer/octicons-react'
import {
  Button,
  Flash,
  FormControl,
  Heading,
  Label,
  Link,
  Select,
  Spinner,
  TextInput,
  Text,
} from '@primer/react'
import {apiFetch, ApiResponseError} from '../http'

type Session = {
  auth_available: boolean
  authenticated: boolean
  user?: {id: number; login: string}
  csrf_token?: string
  install_url?: string | null
  setup_message?: string
}

type Installation = {id: number; login: string; account_type: 'Organization' | 'User'}
type Repository = {
  id: number
  name: string
  full_name: string
  owner: string
  private: boolean
  default_branch: string | null
}
type Notice = Record<string, any>
type ProjectRole = {github_user_id: number; github_login: string; role: string; granted_by: string; created_at: string}
type ProjectRoleData = {
  repository: string
  roles: ProjectRole[]
  role_catalog: Record<string, string>
  can_manage_roles: boolean
  notice: string
}
type PlatformRole = {github_user_id: number; github_login: string; role: string; granted_by: string; created_at: string; revoked_at: string | null}
type PlatformRoleData = {roles: PlatformRole[]; role_catalog: Record<string, string>; bootstrap_admins_configured: boolean}
type PolicyActivationData = {
  repository: string
  can_activate: boolean
  active_policy: {policy_id: string; version: number; digest: string; source?: {pull_number: number; merge_sha: string; path: string}} | null
  project_policy_maintainers: {github_user_id: number; github_login: string}[]
  activation_evidence: string[]
  next_step: string
}
type ActivationReceipt = Record<string, any>
type ConsoleSection = 'overview' | 'github' | 'status'

function sectionFromHash(): ConsoleSection {
  const value = window.location.hash.slice(1)
  return value === 'github' || value === 'status' ? value : 'overview'
}

function errorMessage(error: unknown) {
  if (error instanceof ApiResponseError) return error.message
  return 'The request failed before ACP returned a response.'
}

function App() {
  const [session, setSession] = useState<Session | null>(null)
  const [sessionLoading, setSessionLoading] = useState(true)
  const [installations, setInstallations] = useState<Installation[]>([])
  const [installationsTruncated, setInstallationsTruncated] = useState(false)
  const [account, setAccount] = useState('')
  const [repositories, setRepositories] = useState<Repository[]>([])
  const [repositoriesTruncated, setRepositoriesTruncated] = useState(false)
  const [repository, setRepository] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [setupMessage, setSetupMessage] = useState('')
  const [projectRoles, setProjectRoles] = useState<ProjectRoleData | null>(null)
  const [projectRoleLogin, setProjectRoleLogin] = useState('')
  const [projectRoleName, setProjectRoleName] = useState('project_owner')
  const [projectRoleBusy, setProjectRoleBusy] = useState(false)
  const [projectRoleError, setProjectRoleError] = useState('')
  const [platformRoles, setPlatformRoles] = useState<PlatformRoleData | null>(null)
  const [platformRoleLogin, setPlatformRoleLogin] = useState('')
  const [platformRoleBusy, setPlatformRoleBusy] = useState(false)
  const [platformRoleError, setPlatformRoleError] = useState('')
  const [activationStatus, setActivationStatus] = useState<PolicyActivationData | null>(null)
  const [activationError, setActivationError] = useState('')
  const [activationBusy, setActivationBusy] = useState(false)
  const [activationReceipt, setActivationReceipt] = useState<ActivationReceipt | null>(null)
  const [activationRequestId, setActivationRequestId] = useState('')
  const [activationForm, setActivationForm] = useState({pull_number: '', proposal_path: '', merge_sha: '', expected_digest: ''})
  const [mobileNavigationOpen, setMobileNavigationOpen] = useState(false)
  const [activeSection, setActiveSection] = useState<ConsoleSection>(sectionFromHash)
  const [authNotice] = useState(() => {
    const query = new URLSearchParams(window.location.search)
    if (query.get('connected') === '1') return 'GitHub is connected. Select an installed account and repository to check its ACP status.'
    if (query.get('auth') === 'authorization_expired') return 'That GitHub authorization attempt expired. Start again to connect your account.'
    if (query.get('auth') === 'authorization_failed') return 'GitHub could not complete authorization. Start again and approve the ACP App.'
    return ''
  })

  const navigateToSection = (section: ConsoleSection) => {
    setActiveSection(section)
    setMobileNavigationOpen(false)
    requestAnimationFrame(() => document.getElementById(section)?.scrollIntoView({block: 'start'}))
  }

  const loadSession = useCallback(async () => {
    setSessionLoading(true)
    try {
      const data = await apiFetch<Session>('/console/api/session')
      setSession(data)
      setSetupMessage(data.setup_message || '')
      setError('')
      if (data.authenticated) {
        const result = await apiFetch<{installations: Installation[]; truncated: boolean}>('/console/api/installations')
        const choices = result.installations || []
        setInstallations(choices)
        setInstallationsTruncated(Boolean(result.truncated))
        setAccount(current => choices.some(item => item.login.toLowerCase() === current.toLowerCase())
          ? current : choices[0]?.login || '')
      } else {
        setInstallations([])
        setInstallationsTruncated(false)
        setAccount('')
      }
    } catch (cause) {
      setError(errorMessage(cause))
      setSession(null)
      setInstallations([])
      setInstallationsTruncated(false)
    } finally {
      setSessionLoading(false)
    }
  }, [])

  useEffect(() => { void loadSession() }, [loadSession])

  useEffect(() => {
    const syncSection = () => {
      const section = sectionFromHash()
      setActiveSection(section)
      document.getElementById(section)?.scrollIntoView()
    }
    syncSection()
    window.addEventListener('hashchange', syncSection)
    return () => window.removeEventListener('hashchange', syncSection)
  }, [])

  useEffect(() => {
    if (!session?.authenticated || !account) {
      setRepositories([])
      setRepositoriesTruncated(false)
      setRepository('')
      return
    }
    let active = true
    setBusy(true)
    setError('')
    setRepositoriesTruncated(false)
    apiFetch<{repositories: Repository[]; truncated: boolean}>(`/console/api/repositories?owner=${encodeURIComponent(account)}`)
      .then(data => {
        if (!active) return
        const choices = (data.repositories || []) as Repository[]
        setRepositories(choices)
        setRepositoriesTruncated(Boolean(data.truncated))
        setRepository(current => choices.some(item => item.full_name === current)
          ? current : choices[0]?.full_name || '')
      })
      .catch(cause => { if (active) setError(errorMessage(cause)) })
      .finally(() => { if (active) setBusy(false) })
    return () => { active = false }
  }, [session?.authenticated, account])

  const selectedRepository = useMemo(
    () => repositories.find(item => item.full_name === repository), [repositories, repository],
  )

  const projectRolePath = selectedRepository
    ? `/console/api/repositories/${encodeURIComponent(selectedRepository.owner)}/${encodeURIComponent(selectedRepository.name)}/roles`
    : ''
  const activationPath = selectedRepository
    ? `/console/api/repositories/${encodeURIComponent(selectedRepository.owner)}/${encodeURIComponent(selectedRepository.name)}/policy-activation`
    : ''

  useEffect(() => {
    if (!session?.authenticated) {
      setPlatformRoles(null)
      setPlatformRoleError('')
      return
    }
    let active = true
    apiFetch<PlatformRoleData>('/console/api/platform-roles')
      .then(data => { if (active) { setPlatformRoles(data); setPlatformRoleError('') } })
      .catch(cause => {
        if (active && (!(cause instanceof ApiResponseError) || cause.status !== 403)) {
          setPlatformRoleError(errorMessage(cause))
        }
      })
    return () => { active = false }
  }, [session?.authenticated])

  useEffect(() => {
    if (!session?.authenticated || !selectedRepository || !activationPath) {
      setActivationStatus(null)
      setActivationError('')
      setActivationReceipt(null)
      setActivationRequestId('')
      return
    }
    let active = true
    setActivationStatus(null)
    setActivationError('')
    setActivationReceipt(null)
    apiFetch<PolicyActivationData>(activationPath)
      .then(data => { if (active) setActivationStatus(data) })
      .catch(cause => { if (active) setActivationError(errorMessage(cause)) })
    return () => { active = false }
  }, [session?.authenticated, selectedRepository?.full_name, activationPath])

  useEffect(() => {
    if (!session?.authenticated || !selectedRepository || !projectRolePath) {
      setProjectRoles(null)
      setProjectRoleError('')
      return
    }
    let active = true
    setProjectRoles(null)
    setProjectRoleError('')
    apiFetch<ProjectRoleData>(projectRolePath)
      .then(data => { if (active) setProjectRoles(data) })
      .catch(cause => { if (active) setProjectRoleError(errorMessage(cause)) })
    return () => { active = false }
  }, [session?.authenticated, selectedRepository?.full_name, projectRolePath])

  const changeProjectRole = async (action: 'grant' | 'revoke', login = projectRoleLogin, role = projectRoleName) => {
    if (!projectRolePath || !session?.csrf_token || !projectRoles?.can_manage_roles || projectRoleBusy) return
    setProjectRoleBusy(true)
    setProjectRoleError('')
    try {
      await apiFetch(projectRolePath, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token},
        body: JSON.stringify({action, login, role}),
      })
      setProjectRoles(await apiFetch<ProjectRoleData>(projectRolePath))
      if (action === 'grant') setProjectRoleLogin('')
    } catch (cause) {
      setProjectRoleError(errorMessage(cause))
    } finally {
      setProjectRoleBusy(false)
    }
  }

  const changePlatformRole = async (action: 'grant' | 'revoke', login = platformRoleLogin) => {
    if (!session?.csrf_token || !login.trim() || !platformRoles || platformRoleBusy) return
    setPlatformRoleBusy(true)
    setPlatformRoleError('')
    try {
      await apiFetch('/console/api/platform-roles', {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token},
        body: JSON.stringify({action, login}),
      })
      setPlatformRoles(await apiFetch<PlatformRoleData>('/console/api/platform-roles'))
      if (action === 'grant') setPlatformRoleLogin('')
    } catch (cause) {
      setPlatformRoleError(errorMessage(cause))
    } finally {
      setPlatformRoleBusy(false)
    }
  }

  const submitPolicyActivation = async () => {
    if (!activationPath || !session?.csrf_token || !activationStatus?.can_activate || activationBusy) return
    const requestId = activationRequestId || crypto.randomUUID()
    setActivationRequestId(requestId)
    setActivationBusy(true)
    setActivationError('')
    setActivationReceipt(null)
    try {
      const result = await apiFetch<{status: string; replayed: boolean; receipt: ActivationReceipt}>(activationPath, {
        method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token},
        body: JSON.stringify({...activationForm, pull_number: Number(activationForm.pull_number), request_id: requestId}),
      })
      setActivationReceipt(result.receipt)
      setActivationRequestId('')
      setActivationStatus(await apiFetch<PolicyActivationData>(activationPath))
    } catch (cause) {
      setActivationError(errorMessage(cause))
    } finally {
      setActivationBusy(false)
    }
  }

  const updateActivationField = (field: keyof typeof activationForm, value: string) => {
    setActivationForm(current => ({...current, [field]: value}))
    setActivationRequestId('')
    setActivationReceipt(null)
  }

  const checkStatus = async () => {
    if (!selectedRepository) return
    setBusy(true)
    setError('')
    setNotice(null)
    try {
      const query = new URLSearchParams({owner: selectedRepository.owner, name: selectedRepository.name})
      setNotice(await apiFetch<Notice>(`/notice?${query}`))
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  const signOut = async () => {
    if (!session?.csrf_token) return
    setBusy(true)
    setError('')
    try {
      await apiFetch('/console/api/logout', {
        method: 'POST',
        headers: {'X-CSRF-Token': session.csrf_token},
      })
      setNotice(null)
      await loadSession()
    } catch (cause) {
      setError(errorMessage(cause))
    } finally {
      setBusy(false)
    }
  }

  const explanation: any = notice?.explanation || {}
  const auth = explanation.authorization || {}
  const accountInstallUrl = session?.install_url

  return (
    <div className="app-shell">
      <header className="global-header">
        <div className="global-header__left">
          <Button aria-label="Toggle navigation" aria-expanded={mobileNavigationOpen}
            variant="invisible" size="small" className="menu-button"
            onClick={() => setMobileNavigationOpen(value => !value)} leadingVisual={ThreeBarsIcon} />
          <MarkGithubIcon size={32} aria-label="GitHub" />
          <Text as="span" className="breadcrumb">ACP Console</Text>
          <span className="header-divider">/</span>
          <Text as="span" className="breadcrumb breadcrumb--muted">Control plane</Text>
        </div>
        <nav className={`global-nav${mobileNavigationOpen ? ' global-nav--open' : ''}`} aria-label="Main navigation">
          <a href="#overview" aria-current={activeSection === 'overview' ? 'page' : undefined} onClick={() => navigateToSection('overview')}>Overview</a>
          <a href="#github" aria-current={activeSection === 'github' ? 'page' : undefined} onClick={() => navigateToSection('github')}>GitHub access</a>
          <a href="#status" aria-current={activeSection === 'status' ? 'page' : undefined} onClick={() => navigateToSection('status')}>Authorization status</a>
        </nav>
        {session?.authenticated ? (
          <Button variant="invisible" size="small" onClick={signOut} disabled={busy} leadingVisual={SignOutIcon}>
            Sign out @{session.user?.login}
          </Button>
        ) : <span className="header-spacer" />}
      </header>

      <div className="repo-strip">
        <div className="repo-strip__inner">
          <OrganizationIcon size={16} />
          <span>{account || 'Connect GitHub to select an account'}</span>
          {repository && <><span className="header-divider">/</span><RepoIcon size={16} /><strong>{repository.split('/').at(-1)}</strong></>}
          {notice?.governed && <Label variant="success">Governed</Label>}
          {notice && !notice.governed && <Label variant="secondary">Not governed</Label>}
        </div>
      </div>

      <div className="page-layout" id="overview">
        <aside className="side-nav" aria-label="Console sections">
          <h2>ACP</h2>
          <a className={`side-nav__item${activeSection === 'overview' ? ' side-nav__item--selected' : ''}`} href="#overview" aria-current={activeSection === 'overview' ? 'location' : undefined} onClick={() => navigateToSection('overview')}><RepoIcon size={16} /> Overview</a>
          <a className={`side-nav__item${activeSection === 'github' ? ' side-nav__item--selected' : ''}`} href="#github" aria-current={activeSection === 'github' ? 'location' : undefined} onClick={() => navigateToSection('github')}><OrganizationIcon size={16} /> GitHub access</a>
          <a className={`side-nav__item${activeSection === 'status' ? ' side-nav__item--selected' : ''}`} href="#status" aria-current={activeSection === 'status' ? 'location' : undefined} onClick={() => navigateToSection('status')}><AlertIcon size={16} /> Status lookup</a>
          <div className="side-nav__note">
              <Text as="p" className="small-text">Authorization, project readiness, and GitHub delivery are reported separately.</Text>
          </div>
        </aside>

        <main className="main-content">
          <section className="page-heading">
            <div>
              <Heading as="h1" variant="large">ACP Console</Heading>
              <Text as="p" className="subtitle">Understand why work is held, connect GitHub, and find the next step.</Text>
            </div>
            <Label variant="accent">Preview</Label>
          </section>

          {authNotice && <Flash variant="success" className="inline-flash">{authNotice}</Flash>}
          {error && <Flash variant="danger" className="inline-flash"><strong>Request failed</strong><br />{error}</Flash>}

          <section className="panel" id="github" aria-labelledby="github-heading">
            <div className="panel-heading">
              <div className="panel-heading__icon"><MarkGithubIcon size={20} /></div>
              <div>
                <Heading as="h2" className="small-text" id="github-heading">GitHub access</Heading>
                <Text as="p" className="small-text">Connect your account to see the organizations and repositories ACP can use.</Text>
              </div>
              {session?.authenticated && <Label variant="success" className="connection-label"><CheckCircleFillIcon size={12} /> Connected</Label>}
            </div>
            <div className="panel-body">
              {sessionLoading ? <Spinner size="small" aria-label="Loading GitHub connection" /> : session?.authenticated ? (
                <>
                  <div className="identity-row">
                    <div className="identity-avatar">{session.user?.login.slice(0, 1).toUpperCase()}</div>
                    <div><Text as="strong">{session.user?.login}</Text><Text as="p" className="small-text">Authorized through the ACP GitHub App</Text></div>
                    {accountInstallUrl && <Button as="a" href={accountInstallUrl} variant="default" size="small">Add an organization or repositories</Button>}
                  </div>
                  <Flash variant="default" className="scope-note">
                    GitHub only exposes repositories where the ACP App is installed and your account has access. For each organization, an organization owner must install or update the App and choose its repository scope. SAML organizations may require an active SSO session.
                  </Flash>
                  {(installationsTruncated || repositoriesTruncated) && <Flash variant="warning" className="scope-note">
                    ACP reached its listing safety limit. This list may be incomplete; refine the account scope or contact the ACP operator.
                  </Flash>}
                  <div className="picker-grid">
                    <FormControl>
                      <FormControl.Label>Account</FormControl.Label>
                      <Select value={account} onChange={event => {setAccount(event.target.value); setNotice(null)}}>
                        {installations.map(item => <option key={item.id} value={item.login}>{item.login} · {item.account_type}</option>)}
                      </Select>
                    </FormControl>
                    <FormControl>
                      <FormControl.Label>Repository</FormControl.Label>
                      <Select value={repository} onChange={event => {setRepository(event.target.value); setNotice(null)}} disabled={!repositories.length || busy}>
                        {repositories.map(item => <option key={item.id} value={item.full_name}>{item.full_name}{item.private ? ' · Private' : ' · Public'}</option>)}
                      </Select>
                    </FormControl>
                    <Button variant="primary" onClick={checkStatus} disabled={!selectedRepository || busy} leadingVisual={busy ? Spinner : RepoIcon}>
                      Check status
                    </Button>
                  </div>
                  {selectedRepository && <section className="project-roles" aria-labelledby="project-roles-heading">
                    <div className="section-heading">
                      <Heading as="h3" className="small-text" id="project-roles-heading">Project roles</Heading>
                      {projectRoles && <Label variant={projectRoles.can_manage_roles ? 'success' : 'secondary'}>
                        {projectRoles.can_manage_roles ? 'Repository admin' : 'Read only'}
                      </Label>}
                    </div>
                    <Text as="p" className="small-text">Roles are scoped to {selectedRepository.full_name}. They do not grant GitHub repository access or ACP platform authority.</Text>
                    {projectRoleError && <Flash variant="danger" className="inline-flash">{projectRoleError}</Flash>}
                    {!projectRoles && !projectRoleError && <Spinner size="small" aria-label="Loading project roles" />}
                    {projectRoles && <>
                      {projectRoles.can_manage_roles && <div className="role-grant-form">
                        <FormControl>
                          <FormControl.Label>GitHub username</FormControl.Label>
                          <TextInput value={projectRoleLogin} onChange={event => setProjectRoleLogin(event.target.value)}
                            autoComplete="off" aria-label="GitHub username" />
                        </FormControl>
                        <FormControl>
                          <FormControl.Label>ACP role</FormControl.Label>
                          <Select value={projectRoleName} onChange={event => setProjectRoleName(event.target.value)}>
                            {Object.entries(projectRoles.role_catalog).map(([role, description]) =>
                              <option key={role} value={role}>{role.replaceAll('_', ' ')} — {description}</option>)}
                          </Select>
                        </FormControl>
                        <Button variant="primary" disabled={!projectRoleLogin.trim() || projectRoleBusy}
                          onClick={() => void changeProjectRole('grant')}>Grant role</Button>
                      </div>}
                      {!projectRoles.roles.length ? <Text as="p" className="small-text">No project roles have been assigned.</Text> :
                        <ul className="role-list">{projectRoles.roles.map(item => <li key={`${item.github_user_id}:${item.role}`}>
                          <div><Text as="strong">@{item.github_login}</Text><Text as="span" className="role-name">{item.role.replaceAll('_', ' ')}</Text>
                            <Text as="p" className="small-text">Granted by @{item.granted_by}</Text></div>
                          {projectRoles.can_manage_roles && <Button size="small" variant="danger" disabled={projectRoleBusy}
                            onClick={() => void changeProjectRole('revoke', item.github_login, item.role)}>Revoke</Button>}
                        </li>)}</ul>}
                    </>}
                  </section>}
                  {selectedRepository && <section className="project-roles" aria-labelledby="policy-activation-heading">
                    <div className="section-heading">
                      <Heading as="h3" className="small-text" id="policy-activation-heading">Policy activation</Heading>
                      {activationStatus?.active_policy && <Label variant="success">
                        {activationStatus.active_policy.policy_id} · v{activationStatus.active_policy.version}
                      </Label>}
                    </div>
                    <Text as="p" className="small-text">
                      A merged proposal only becomes active after ACP verifies its exact commit, maintainer approval,
                      current operator authority, and policy signature.
                    </Text>
                    {activationError && <Flash variant="danger" className="inline-flash">{activationError}</Flash>}
                    {!activationStatus && !activationError && <Spinner size="small" aria-label="Loading policy activation status" />}
                    {activationStatus && <>
                      {activationStatus.active_policy?.source && <Text as="p" className="small-text">
                        Active from pull request #{activationStatus.active_policy.source.pull_number} at {' '}
                        <code>{activationStatus.active_policy.source.merge_sha.slice(0, 12)}</code> · {' '}
                        <code>{activationStatus.active_policy.source.path}</code>
                      </Text>}
                      {activationStatus.can_activate ? <>
                        <Text as="p" className="small-text">ACP will recheck these conditions on every request: {activationStatus.activation_evidence.join(' · ')}.</Text>
                        <div className="role-grant-form activation-form">
                          <FormControl>
                            <FormControl.Label>Merged pull request number</FormControl.Label>
                            <TextInput type="number" min="1" step="1" value={activationForm.pull_number}
                              onChange={event => updateActivationField('pull_number', event.target.value)} />
                          </FormControl>
                          <FormControl>
                            <FormControl.Label>Proposal path</FormControl.Label>
                            <TextInput value={activationForm.proposal_path}
                              onChange={event => updateActivationField('proposal_path', event.target.value)}
                              placeholder="policy-proposals/production.json" />
                          </FormControl>
                          <FormControl>
                            <FormControl.Label>Exact merge commit SHA</FormControl.Label>
                            <TextInput value={activationForm.merge_sha}
                              onChange={event => updateActivationField('merge_sha', event.target.value)} />
                          </FormControl>
                          <FormControl>
                            <FormControl.Label>Expected canonical policy digest</FormControl.Label>
                            <TextInput value={activationForm.expected_digest}
                              onChange={event => updateActivationField('expected_digest', event.target.value)} />
                          </FormControl>
                          <Button variant="primary" disabled={activationBusy || !activationForm.pull_number
                            || !activationForm.proposal_path || !activationForm.merge_sha || !activationForm.expected_digest}
                            onClick={() => void submitPolicyActivation()}>
                            {activationBusy ? 'Verifying and activating…' : 'Verify and activate policy'}
                          </Button>
                        </div>
                      </> : <Flash variant="default" className="scope-note">{activationStatus.next_step}</Flash>}
                    </>}
                    {activationReceipt && <details className="receipt-details">
                      <summary>Signed activation receipt</summary>
                      <pre>{JSON.stringify(activationReceipt, null, 2)}</pre>
                    </details>}
                  </section>}
                  {platformRoleError && <Flash variant="danger" className="inline-flash">{platformRoleError}</Flash>}
                  {platformRoles && <section className="project-roles" aria-labelledby="platform-roles-heading">
                    <div className="section-heading">
                      <Heading as="h3" className="small-text" id="platform-roles-heading">ACP operators</Heading>
                      <Label variant="secondary">Platform authority</Label>
                    </div>
                    <Text as="p" className="small-text">Only GitHub IDs configured as platform administrators can grant or revoke this role. Operator actions are recorded in the ACP audit trail.</Text>
                    <div className="role-grant-form">
                      <FormControl>
                        <FormControl.Label>GitHub username</FormControl.Label>
                        <TextInput value={platformRoleLogin} onChange={event => setPlatformRoleLogin(event.target.value)}
                          autoComplete="off" aria-label="GitHub username for ACP operator" />
                      </FormControl>
                      <Button variant="primary" disabled={!platformRoleLogin.trim() || platformRoleBusy}
                        onClick={() => void changePlatformRole('grant')}>Grant ACP operator</Button>
                    </div>
                    {!platformRoles.roles.length ? <Text as="p" className="small-text">No ACP operators have been assigned.</Text> :
                      <ul className="role-list">{platformRoles.roles.map(item => <li key={`${item.github_user_id}:${item.role}`}>
                        <div><Text as="strong">@{item.github_login}</Text><Text as="span" className="role-name">
                          {item.revoked_at ? 'revoked' : item.role.replaceAll('_', ' ')}
                        </Text><Text as="p" className="small-text">Granted by @{item.granted_by}</Text></div>
                        <Button size="small" variant={item.revoked_at ? 'default' : 'danger'} disabled={platformRoleBusy}
                          onClick={() => void changePlatformRole(item.revoked_at ? 'grant' : 'revoke', item.github_login)}>
                          {item.revoked_at ? 'Restore' : 'Revoke'}
                        </Button>
                      </li>)}</ul>}
                  </section>}
                  {!installations.length && <Text as="p" className="small-text">No GitHub App installations are available to this account yet.</Text>}
                </>
              ) : session?.auth_available ? (
                <div className="connect-row">
                  <div>
                    <Text as="strong">Authorize the ACP GitHub App</Text>
                    <Text as="p" className="small-text">GitHub will show the permissions and account access before you approve.</Text>
                  </div>
                  <Button as="a" href="/console/auth/github/start" variant="primary" leadingVisual={SignInIcon}>Continue with GitHub</Button>
                </div>
              ) : (
                <Flash variant="warning">
                  {setupMessage || 'GitHub authorization is not configured for this deployment.'}
                </Flash>
              )}
            </div>
          </section>

          <section className="status-section" id="status" aria-labelledby="status-heading">
            <div className="section-heading">
              <Heading as="h2" className="small-text" id="status-heading">Authorization status</Heading>
              <Text as="p" className="small-text">A status lookup is not an action-specific authorization or a GitHub review result.</Text>
            </div>
            {!notice ? (
              <div className="empty-state">
                <RepoIcon size={24} />
                <Heading as="h3" className="small-text">Select a repository to check</Heading>
                <Text as="p" className="small-text">ACP will report its policy state, evidence, and the person responsible for the next step.</Text>
              </div>
            ) : (
              <div className="status-result">
                <div className="result-title">
                  <div><Text as="p" className="small-text">Repository</Text><Heading as="h3" className="small-text">{notice.resource}</Heading></div>
                  <Label variant={auth.status === 'ACTIVE_BLOCK' ? 'danger' : notice.governed ? 'success' : 'secondary'}>
                    {auth.status || (notice.governed ? 'Status available' : 'Not governed')}
                  </Label>
                </div>
                <div className="result-grid">
                  <article><Text as="p" className="small-text">Project readiness</Text><strong>{explanation.project_readiness?.status || 'NOT EVALUATED'}</strong></article>
                  <article><Text as="p" className="small-text">GitHub review and deployment</Text><strong>{explanation.github_review_and_deployment?.status || 'NOT EVALUATED'}</strong></article>
                </div>
                <dl className="details-list">
                  <dt>Policy</dt><dd>{notice.policy_id ? `${notice.policy_id} · v${notice.policy_version}` : 'No active policy'}</dd>
                  <dt>Evidence checked</dt><dd>{(explanation.evidence_checked || []).map((item: any) => `${item.check}: ${item.status}`).join(' · ') || 'None reported'}</dd>
                  <dt>Unmet conditions</dt><dd>{(explanation.unmet_conditions || []).join(' · ') || 'None'}</dd>
                  <dt>Responsible role</dt><dd>{explanation.responsible_role || 'Not specified'}</dd>
                  <dt>Next step</dt><dd>{explanation.next_step || notice.note || 'Review the governing repository process.'}</dd>
                  <dt>Checked at</dt><dd>{notice.checked_at || 'Not reported'}</dd>
                </dl>
              </div>
            )}
          </section>

          <footer className="page-footer">
            <Text as="p" className="small-text">ACP separates authorization from project readiness and GitHub review. Agents may request and explain decisions; they cannot approve exceptions or change policy.</Text>
            <Link href="https://github.com/zachshallbetter/acp-gateway">Source</Link>
          </footer>
        </main>
      </div>
    </div>
  )
}

export {App}
