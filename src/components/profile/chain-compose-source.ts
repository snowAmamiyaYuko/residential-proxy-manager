import type {
  ClashProxyNode,
  ComposedProfileResult,
} from '@/services/profile-composer'

export type BaseSourceKind = 'none' | 'profile' | 'file' | 'manual'

export interface ProfileProvidersLoadResult {
  providerNodes: Record<string, ClashProxyNode[]>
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
  providerNodes: Record<string, ClashProxyNode[]>
  providerError: string
  result: ComposedProfileResult | null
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

export function createInitialChainComposeSourceState(): ChainComposeSourceState {
  return {
    open: false,
    selectedUid: '',
    baseSourceKind: 'none',
    baseYaml: '',
    exitYaml: '',
    loadingBase: false,
    loadingExit: false,
    providerNodes: {},
    providerError: '',
    result: null,
    errorMsg: '',
  }
}

/**
 * Monotonic generation-guarded async source controller for ChainComposeDialog (B2 · P2-07).
 *
 * Guarantees:
 * - Switching base profile clears stale YAML, compose results, and provider nodes immediately.
 * - Slow profile reads, failed profile reads, local file imports, manual edits, and
 *   dialog close/reopen never overwrite a newer source or reopen session.
 * - Compose / copy / export / save are strictly gated while any source load is active.
 * - Browser-imported standalone YAML files never invoke host provider directory lookup.
 */
export function createChainComposeSourceController(
  deps: ChainComposeSourceDeps,
) {
  let state = createInitialChainComposeSourceState()
  let sessionSeq = 0
  let baseSeq = 0
  let exitSeq = 0
  let providerSeq = 0

  const emit = (patch: Partial<ChainComposeSourceState>) => {
    state = { ...state, ...patch }
    deps.onStateChange?.(state)
  }

  const getState = () => state
  const getSession = () => sessionSeq

  const openDialog = (defaultUid?: string) => {
    sessionSeq += 1
    emit({
      open: true,
      errorMsg: '',
      result: null,
      loadingBase: false,
      loadingExit: false,
    })
    if (defaultUid && !state.baseYaml) {
      void selectProfile(defaultUid)
    }
  }

  const closeDialog = () => {
    sessionSeq += 1
    baseSeq += 1
    exitSeq += 1
    providerSeq += 1
    emit({
      open: false,
      loadingBase: false,
      loadingExit: false,
    })
  }

  const selectProfile = async (uid: string) => {
    baseSeq += 1
    providerSeq += 1
    const mySession = sessionSeq
    const mySeq = baseSeq

    emit({
      selectedUid: uid,
      baseSourceKind: uid ? 'profile' : 'none',
      baseYaml: '',
      loadingBase: Boolean(uid),
      providerNodes: {},
      providerError: '',
      result: null,
      errorMsg: '',
    })

    if (!uid) return

    try {
      const content = await deps.readProfileFile(uid)
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      let providerNodes: Record<string, ClashProxyNode[]> = {}
      let providerError = ''
      if (deps.readProfileProviders) {
        try {
          const loaded = await deps.readProfileProviders(uid)
          if (mySession !== sessionSeq || mySeq !== baseSeq) return
          if (loaded) {
            providerNodes = loaded.providerNodes ?? {}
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
        providerError,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: '',
        loadingBase: false,
        providerNodes: {},
        providerError: '',
        result: null,
        errorMsg: deps.readFailedMessage,
      })
    }
  }

  const importBaseFile = async (readFileText: () => Promise<string>) => {
    baseSeq += 1
    providerSeq += 1
    const mySession = sessionSeq
    const mySeq = baseSeq

    emit({
      selectedUid: '',
      baseSourceKind: 'file',
      baseYaml: '',
      loadingBase: true,
      providerNodes: {},
      providerError: '',
      result: null,
      errorMsg: '',
    })

    try {
      const text = await readFileText()
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: text,
        loadingBase: false,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== baseSeq) return
      emit({
        baseYaml: '',
        loadingBase: false,
        result: null,
        errorMsg: deps.readFailedMessage,
      })
    }
  }

  const editBaseYaml = (text: string) => {
    baseSeq += 1
    providerSeq += 1
    emit({
      selectedUid: '',
      baseSourceKind: text ? 'manual' : 'none',
      baseYaml: text,
      loadingBase: false,
      providerNodes: {},
      providerError: '',
      result: null,
      errorMsg: '',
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
      errorMsg: '',
    })

    try {
      const text = await readFileText()
      if (mySession !== sessionSeq || mySeq !== exitSeq) return
      emit({
        exitYaml: text,
        loadingExit: false,
      })
    } catch {
      if (mySession !== sessionSeq || mySeq !== exitSeq) return
      emit({
        exitYaml: '',
        loadingExit: false,
        result: null,
        errorMsg: deps.readFailedMessage,
      })
    }
  }

  const editExitYaml = (text: string) => {
    exitSeq += 1
    emit({
      exitYaml: text,
      loadingExit: false,
      result: null,
    })
  }

  const importProviderFile = async (
    providerName: string,
    readFileText: () => Promise<string>,
    parseNodes: (text: string) => ClashProxyNode[],
  ) => {
    providerSeq += 1
    const mySession = sessionSeq
    const myBaseSeq = baseSeq
    const myProvSeq = providerSeq
    emit({ result: null, errorMsg: '', providerError: '' })
    try {
      const text = await readFileText()
      if (
        mySession !== sessionSeq ||
        myBaseSeq !== baseSeq ||
        myProvSeq !== providerSeq
      ) {
        return
      }
      const nodes = parseNodes(text)
      emit({
        providerNodes: {
          ...state.providerNodes,
          [providerName]: nodes,
        },
        providerError: '',
        result: null,
      })
    } catch (err) {
      if (
        mySession !== sessionSeq ||
        myBaseSeq !== baseSeq ||
        myProvSeq !== providerSeq
      ) {
        return
      }
      emit({
        providerError: err instanceof Error ? err.message : String(err),
        result: null,
      })
    }
  }

  const clearResult = () => {
    if (state.result !== null) {
      emit({ result: null })
    }
  }

  const setComposeOutcome = (
    composed: ComposedProfileResult | null,
    errorMsg = '',
  ) => {
    if (state.loadingBase || state.loadingExit) return false
    emit({ result: composed, errorMsg })
    return true
  }

  const canCompose = () =>
    !state.loadingBase &&
    !state.loadingExit &&
    state.baseYaml.trim().length > 0 &&
    !state.providerError

  const canExportOrSave = () =>
    !state.loadingBase && !state.loadingExit && state.result !== null

  return {
    getState,
    getSession,
    openDialog,
    closeDialog,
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
  }
}
