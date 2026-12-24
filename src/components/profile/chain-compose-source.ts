import type {
  ClashProxyNode,
  ComposedProfileMeta,
  ComposedProfileResult,
} from '@/services/profile-composer'

export type BaseSourceKind = 'none' | 'profile' | 'file' | 'manual'

export interface ProfileProvidersLoadResult {
  providerNodes: Record<string, ClashProxyNode[]>
  composedMeta?: ComposedProfileMeta | null
  error?: string
}

export interface ChainComposeSourceState {
  open: boolean
  selectedUid: string
  baseSourceKind: BaseSourceKind
  baseYaml: string
  exitYaml: string
  loadingBase: boolean
  loadingExit: boolean
  loadingProviders: string[]
  providerNodes: Record<string, ClashProxyNode[]>
  inheritedMeta: ComposedProfileMeta | null
  manualProviderNames: string[]
  providerErrors: Record<string, string>
  providerError: string
  inputVersion: number
  result: ComposedProfileResult | null
  resultInputVersion: number | null
  saving: boolean
  errorMsg: string
}

export interface ChainComposeSourceDeps {
  readProfileFile: (uid: string) => Promise<string>
  readProfileProviders?: (
    uid: string,
  ) => Promise<ProfileProvidersLoadResult | null>
  readFailedMessage: string
  onStateChange?: (state: ChainComposeSourceState) => void
}

export interface SaveComposedProfileOptions {
  saveFn: (snapshot: ComposedProfileResult) => Promise<void>
  onSaved: () => Promise<void> | void
  saveFailedMessage: string
  refreshFailedMessage: string
}

export type SaveComposedProfileOutcome =
  | { ok: true }
  | { ok: false; stage: 'blocked' | 'create' | 'refresh'; stale?: boolean }

export function createInitialChainComposeSourceState(): ChainComposeSourceState {
  return {
    open: false,
    selectedUid: '',
    baseSourceKind: 'none',
    baseYaml: '',
    exitYaml: '',
    loadingBase: false,
    loadingExit: false,
    loadingProviders: [],
    providerNodes: {},
    inheritedMeta: null,
    manualProviderNames: [],
    providerErrors: {},
    providerError: '',
    inputVersion: 0,
    result: null,
    resultInputVersion: null,
    saving: false,
    errorMsg: '',
  }
}

function summarizeProviderErrors(errors: Record<string, string>): string {
  const entries = Object.entries(errors).filter(([, msg]) => Boolean(msg))
  if (entries.length === 0) return ''
  return entries.map(([name, msg]) => `${name}: ${msg}`).join('；')
}

/**
 * Monotonic generation-guarded async source & save controller for ChainComposeDialog (B2 · P2-07).
 *
 * Guarantees:
 * - Every input mutation (base, exit, provider, target group/mode) increments `inputVersion`
 *   and immediately invalidates `result` / `resultInputVersion`.
 * - Switching base profile clears stale YAML, compose results, and provider state immediately.
 * - Per-provider monotonic sequences allow multiple distinct providers to load concurrently
 *   in any resolution order while blocking compose/save whenever any provider is loading.
 * - Replacing a provider clears its previous nodes immediately so old nodes never leak.
 * - Save failures NEVER write stale snapshots back into state; late save errors after
 *   switching sources or editing are discarded silently.
 * - Post-create refresh failures are reported separately from create failures so users
 *   are not misled into creating duplicate local profiles.
 */
export function createChainComposeSourceController(
  deps: ChainComposeSourceDeps,
) {
  let state = createInitialChainComposeSourceState()
  let sessionSeq = 0
  let baseSeq = 0
  let exitSeq = 0
  let providerSeqByName = new Map<string, number>()

  const emit = (patch: Partial<ChainComposeSourceState>) => {
    state = { ...state, ...patch }
    deps.onStateChange?.(state)
  }

  const getState = () => state
  const getSession = () => sessionSeq

  const resetProviderTracking = () => {
    providerSeqByName = new Map<string, number>()
  }

  const bumpInputVersion = () => {
    emit({
      inputVersion: state.inputVersion + 1,
      result: null,
      resultInputVersion: null,
    })
  }

  const openDialog = (defaultUid?: string) => {
    sessionSeq += 1
    emit({
      open: true,
      errorMsg: '',
      result: null,
      resultInputVersion: null,
      loadingBase: false,
      loadingExit: false,
      loadingProviders: [],
      saving: false,
      inputVersion: state.inputVersion + 1,
    })
    if (defaultUid && !state.baseYaml) {
      void selectProfile(defaultUid)
    }
  }

  const closeDialog = () => {
    sessionSeq += 1
    baseSeq += 1
    exitSeq += 1
    resetProviderTracking()
    emit({
      open: false,
      loadingBase: false,
      loadingExit: false,
      loadingProviders: [],
      saving: false,
      inputVersion: state.inputVersion + 1,
    })
  }

  const selectProfile = async (uid: string) => {
    baseSeq += 1
    resetProviderTracking()
    const mySession = sessionSeq
    const mySeq = baseSeq

    emit({
      selectedUid: uid,
      baseSourceKind: uid ? 'profile' : 'none',
      baseYaml: '',
      loadingBase: Boolean(uid),
      loadingProviders: [],
      providerNodes: {},
      inheritedMeta: null,
      manualProviderNames: [],
      providerErrors: {},
      providerError: '',
      result: null,
      resultInputVersion: null,
      errorMsg: '',
      inputVersion: state.inputVersion + 1,
    })

    if (!uid) return

    try {
      const content = await deps.readProfileFile(uid)
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      let providerNodes: Record<string, ClashProxyNode[]> = {}
      let inheritedMeta: ComposedProfileMeta | null = null
      let providerError = ''
      if (deps.readProfileProviders) {
        try {
          const loaded = await deps.readProfileProviders(uid)
          if (mySession !== sessionSeq || mySeq !== baseSeq) return
          if (loaded) {
            providerNodes = loaded.providerNodes ?? {}
            inheritedMeta = loaded.composedMeta ?? null
            providerError = loaded.error ?? ''
          }
        } catch (err) {
          if (mySession !== sessionSeq || mySeq !== baseSeq) return
          providerError = err instanceof Error ? err.message : String(err)
        }
      }
      emit({
        baseYaml: content,
        loadingBase: false,
        providerNodes,
        inheritedMeta,
        manualProviderNames: [],
        providerErrors: {},
        providerError,
        result: null,
        resultInputVersion: null,
        inputVersion: state.inputVersion + 1,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: '',
        loadingBase: false,
        providerNodes: {},
        inheritedMeta: null,
        manualProviderNames: [],
        providerErrors: {},
        providerError: '',
        result: null,
        resultInputVersion: null,
        errorMsg: deps.readFailedMessage,
        inputVersion: state.inputVersion + 1,
      })
    }
  }

  const importBaseFile = async (readFileText: () => Promise<string>) => {
    baseSeq += 1
    resetProviderTracking()
    const mySession = sessionSeq
    const mySeq = baseSeq

    emit({
      selectedUid: '',
      baseSourceKind: 'file',
      baseYaml: '',
      loadingBase: true,
      loadingProviders: [],
      providerNodes: {},
      inheritedMeta: null,
      manualProviderNames: [],
      providerErrors: {},
      providerError: '',
      result: null,
      resultInputVersion: null,
      errorMsg: '',
      inputVersion: state.inputVersion + 1,
    })

    try {
      const text = await readFileText()
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: text,
        loadingBase: false,
        result: null,
        resultInputVersion: null,
        inputVersion: state.inputVersion + 1,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: '',
        loadingBase: false,
        result: null,
        resultInputVersion: null,
        errorMsg: deps.readFailedMessage,
        inputVersion: state.inputVersion + 1,
      })
    }
  }

  const editBaseYaml = (text: string) => {
    baseSeq += 1
    resetProviderTracking()
    emit({
      selectedUid: '',
      baseSourceKind: text ? 'manual' : 'none',
      baseYaml: text,
      loadingBase: false,
      loadingProviders: [],
      providerNodes: {},
      inheritedMeta: null,
      manualProviderNames: [],
      providerErrors: {},
      providerError: '',
      result: null,
      resultInputVersion: null,
      errorMsg: '',
      inputVersion: state.inputVersion + 1,
    })
  }

  const importExitFile = async (readFileText: () => Promise<string>) => {
    exitSeq += 1
    const mySession = sessionSeq
    const mySeq = exitSeq

    emit({
      exitYaml: '',
      loadingExit: true,
      result: null,
      resultInputVersion: null,
      errorMsg: '',
      inputVersion: state.inputVersion + 1,
    })

    try {
      const text = await readFileText()
      if (mySession !== sessionSeq || mySeq !== exitSeq) return
      emit({
        exitYaml: text,
        loadingExit: false,
        result: null,
        resultInputVersion: null,
        inputVersion: state.inputVersion + 1,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== exitSeq) return
      emit({
        exitYaml: '',
        loadingExit: false,
        result: null,
        resultInputVersion: null,
        errorMsg: deps.readFailedMessage,
        inputVersion: state.inputVersion + 1,
      })
    }
  }

  const editExitYaml = (text: string) => {
    exitSeq += 1
    emit({
      exitYaml: text,
      loadingExit: false,
      result: null,
      resultInputVersion: null,
      inputVersion: state.inputVersion + 1,
    })
  }

  const importProviderFile = async (
    providerName: string,
    readFileText: () => Promise<string>,
    parseNodes: (text: string) => ClashProxyNode[],
  ) => {
    const mySession = sessionSeq
    const myBaseSeq = baseSeq
    const myProvSeq = (providerSeqByName.get(providerName) ?? 0) + 1
    providerSeqByName.set(providerName, myProvSeq)

    // Immediately drop previous nodes for this provider and mark it loading so
    // stale nodes can never leak into compose/export/save while replacement is pending.
    const nextNodes = { ...state.providerNodes }
    delete nextNodes[providerName]
    const nextErrors = { ...state.providerErrors }
    delete nextErrors[providerName]
    const nextLoading = state.loadingProviders.includes(providerName)
      ? state.loadingProviders
      : [...state.loadingProviders, providerName]

    emit({
      providerNodes: nextNodes,
      manualProviderNames: state.manualProviderNames.filter(
        (n) => n !== providerName,
      ),
      providerErrors: nextErrors,
      providerError: summarizeProviderErrors(nextErrors),
      loadingProviders: nextLoading,
      result: null,
      resultInputVersion: null,
      errorMsg: '',
      inputVersion: state.inputVersion + 1,
    })

    try {
      const text = await readFileText()
      if (
        mySession !== sessionSeq ||
        myBaseSeq !== baseSeq ||
        providerSeqByName.get(providerName) !== myProvSeq
      ) {
        return
      }
      const nodes = parseNodes(text)
      const updatedErrors = { ...state.providerErrors }
      delete updatedErrors[providerName]
      const updatedManual = state.manualProviderNames.includes(providerName)
        ? state.manualProviderNames
        : [...state.manualProviderNames, providerName]
      emit({
        providerNodes: {
          ...state.providerNodes,
          [providerName]: nodes,
        },
        manualProviderNames: updatedManual,
        providerErrors: updatedErrors,
        providerError: summarizeProviderErrors(updatedErrors),
        loadingProviders: state.loadingProviders.filter(
          (n) => n !== providerName,
        ),
        result: null,
        resultInputVersion: null,
        inputVersion: state.inputVersion + 1,
      })
    } catch (err) {
      if (
        mySession !== sessionSeq ||
        myBaseSeq !== baseSeq ||
        providerSeqByName.get(providerName) !== myProvSeq
      ) {
        return
      }
      const updatedNodes = { ...state.providerNodes }
      delete updatedNodes[providerName]
      const updatedErrors = {
        ...state.providerErrors,
        [providerName]: err instanceof Error ? err.message : String(err),
      }
      emit({
        providerNodes: updatedNodes,
        manualProviderNames: state.manualProviderNames.filter(
          (n) => n !== providerName,
        ),
        providerErrors: updatedErrors,
        providerError: summarizeProviderErrors(updatedErrors),
        loadingProviders: state.loadingProviders.filter(
          (n) => n !== providerName,
        ),
        result: null,
        resultInputVersion: null,
        inputVersion: state.inputVersion + 1,
      })
    }
  }

  const clearResult = () => {
    if (state.result !== null || state.resultInputVersion !== null) {
      emit({ result: null, resultInputVersion: null })
    }
  }

  const isAnySourceLoading = () =>
    state.loadingBase ||
    state.loadingExit ||
    state.loadingProviders.length > 0

  const setComposeOutcome = (
    composed: ComposedProfileResult | null,
    errorMsg = '',
  ) => {
    if (isAnySourceLoading()) return false
    emit({
      result: composed,
      resultInputVersion: composed ? state.inputVersion : null,
      errorMsg,
    })
    return true
  }

  const canCompose = () =>
    !isAnySourceLoading() &&
    !state.saving &&
    state.baseYaml.trim().length > 0 &&
    !state.providerError

  const canExportOrSave = () =>
    !isAnySourceLoading() &&
    !state.saving &&
    state.result !== null &&
    state.resultInputVersion === state.inputVersion

  const saveComposedProfile = async (
    opts: SaveComposedProfileOptions,
  ): Promise<SaveComposedProfileOutcome> => {
    if (!canExportOrSave() || !state.result) {
      return { ok: false, stage: 'blocked' }
    }
    const saveSession = sessionSeq
    const saveInputVersion = state.inputVersion
    const snapshot = state.result
    emit({ saving: true, errorMsg: '' })

    try {
      await opts.saveFn(snapshot)
    } catch (error) {
      const stillSame =
        sessionSeq === saveSession &&
        state.inputVersion === saveInputVersion &&
        state.result === snapshot
      // NEVER restore stale `snapshot` into state on failure!
      emit({
        saving: false,
        ...(stillSame
          ? {
              errorMsg:
                error instanceof Error ? error.message : opts.saveFailedMessage,
            }
          : {}),
      })
      return { ok: false, stage: 'create', stale: !stillSame }
    }

    // Creation succeeded: clear `result` on the matching input version so a
    // post-create refresh error never leads the user into duplicate creation.
    const stillSameAfterCreate =
      sessionSeq === saveSession && state.inputVersion === saveInputVersion
    if (stillSameAfterCreate) {
      emit({ result: null, resultInputVersion: null })
    }

    try {
      await opts.onSaved()
    } catch (refreshError) {
      const stillOpenSameSession = sessionSeq === saveSession
      emit({
        saving: false,
        ...(stillOpenSameSession
          ? {
              errorMsg: `${opts.refreshFailedMessage}${
                refreshError instanceof Error && refreshError.message
                  ? `（${refreshError.message}）`
                  : ''
              }`,
            }
          : {}),
      })
      return {
        ok: false,
        stage: 'refresh',
        stale: !stillOpenSameSession,
      }
    }

    emit({ saving: false })
    if (sessionSeq === saveSession && state.inputVersion === saveInputVersion) {
      closeDialog()
    }
    return { ok: true }
  }

  return {
    getState,
    getSession,
    openDialog,
    closeDialog,
    bumpInputVersion,
    selectProfile,
    importBaseFile,
    editBaseYaml,
    importExitFile,
    editExitYaml,
    importProviderFile,
    clearResult,
    setComposeOutcome,
    canCompose,
    canExportOrSave,
    saveComposedProfile,
  }
}
