import {
  ContentCopyRounded,
  DownloadRounded,
  SaveRounded,
  UploadFileRounded,
} from '@mui/icons-material'
import {
  Alert,
  Box,
  Button,
  Chip,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { useLockFn } from 'ahooks'
import {
  type ChangeEvent,
  type Ref,
  use,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react'
import { useTranslation } from 'react-i18next'

import { BaseDialog, Switch } from '@/components/base'
import { LineArchiveContext } from '@/hooks/use-line-archive'
import { useProfiles } from '@/hooks/use-profiles'
import { createProfile, readProfileFile } from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'
import {
  composeChainProfile,
  extractEntryDns,
  isRegionalFront,
  listExternalProviders,
  parseExitNodesYaml,
  parseProfileYaml,
  parseProviderNodesYaml,
  type ClashProxyNode,
  type ComposedProfileMeta,
  type PreferredGroupMode,
} from '@/services/profile-composer'
import {
  createDefaultScreeningConditions,
  entriesFromArchive,
  planConfirmedQualityPrune,
  selectPublishPlan,
  type PublishMode,
  type ScreeningConditions,
} from '@/services/quality-library'

import {
  createChainComposeSourceController,
  createInitialChainComposeSourceState,
  type ChainComposeSourceState,
  type ProfileProvidersLoadResult,
} from './chain-compose-source'

interface StandaloneEngineBridge {
  readProfileProviders?: (
    uid: string,
  ) => Promise<ProfileProvidersLoadResult | null>
  saveComposedProfile?: (payload: {
    item: { type: 'local'; name: string; desc: string }
    fileData: string
    composedMeta: ComposedProfileMeta
  }) => Promise<{ ok: boolean; uid: string }>
}

function getStandaloneEngineBridge(): StandaloneEngineBridge | undefined {
  if (typeof window === 'undefined') return undefined
  return (
    window as Window & { __VFC_LINE_ENGINE__?: StandaloneEngineBridge }
  ).__VFC_LINE_ENGINE__
}

export interface ChainComposeDialogRef {
  open: () => void
}

interface Props {
  onSaved: () => Promise<void> | void
  ref?: Ref<ChainComposeDialogRef>
}

export function ChainComposeDialog({ onSaved, ref }: Props) {
  const { t } = useTranslation()
  const { profiles } = useProfiles()
  const archiveState = use(LineArchiveContext)

  const [sourceState, setSourceState] = useState<ChainComposeSourceState>(() =>
    createInitialChainComposeSourceState(),
  )
  const [preferredGroupMode, setPreferredGroupMode] =
    useState<PreferredGroupMode>('auto')
  const [preferredGroup, setPreferredGroup] = useState('')
  const [outputName, setOutputName] = useState('')
  const [conditions, setConditions] = useState<ScreeningConditions>(() =>
    createDefaultScreeningConditions(),
  )

  const baseFileInputRef = useRef<HTMLInputElement>(null)
  const exitFileInputRef = useRef<HTMLInputElement>(null)
  const providerFileInputRef = useRef<HTMLInputElement>(null)
  const activeProviderTargetRef = useRef<string>('')
  const readFailedRef = useRef('')
  readFailedRef.current = t('profiles.modals.chainCompose.readFailed')

  const controllerRef = useRef<ReturnType<
    typeof createChainComposeSourceController
  > | null>(null)
  if (!controllerRef.current) {
    controllerRef.current = createChainComposeSourceController({
      readProfileFile: (uid) => readProfileFile(uid),
      readProfileProviders: (uid) => {
        const bridge = getStandaloneEngineBridge()
        if (typeof bridge?.readProfileProviders !== 'function') {
          return Promise.resolve(null)
        }
        return bridge.readProfileProviders(uid)
      },
      get readFailedMessage() {
        return readFailedRef.current
      },
      onStateChange: (next) => setSourceState(next),
    })
  }
  const controller = controllerRef.current

  const {
    open,
    selectedUid,
    baseSourceKind,
    baseYaml,
    exitYaml,
    loadingBase,
    loadingExit,
    loadingProviders,
    providerNodes,
    inheritedMeta,
    manualProviderNames,
    providerError,
    result,
    saving,
    errorMsg,
  } = sourceState
  const isAnyLoading = loadingBase || loadingExit || loadingProviders.length > 0

  const profileOptions = useMemo(
    () =>
      (profiles?.items ?? []).filter(
        (item) => item.type === 'local' || item.type === 'remote',
      ),
    [profiles?.items],
  )

  const parsedBaseMeta = useMemo(() => {
    if (!baseYaml.trim()) {
      return {
        selectGroups: [] as string[],
        externalProviders: [] as ReturnType<typeof listExternalProviders>,
      }
    }
    try {
      const doc = parseProfileYaml(baseYaml)
      const selectGroups = (doc['proxy-groups'] ?? [])
        .filter((g) => g?.type === 'select' && typeof g.name === 'string')
        .map((g) => g.name)
      const externalProviders = listExternalProviders(doc)
      return { selectGroups, externalProviders }
    } catch {
      return {
        selectGroups: [] as string[],
        externalProviders: [] as ReturnType<typeof listExternalProviders>,
      }
    }
  }, [baseYaml])

  const defaultProfileUid = profiles?.current || profileOptions[0]?.uid || ''

  useImperativeHandle(
    ref,
    () => ({
      open: () => {
        if (!outputName) {
          setOutputName(t('profiles.modals.chainCompose.defaultOutputName'))
        }
        controller.openDialog(defaultProfileUid || undefined)
      },
    }),
    [controller, defaultProfileUid, outputName, t],
  )

  const qualitySummary = useMemo(() => {
    if (!archiveState?.archive) return null
    const entries = entriesFromArchive(archiveState.archive, conditions)
    const plan = selectPublishPlan({
      entries,
      conditions,
      currentRoundPassedIds: archiveState.archive.lines
        .filter((line) => line.inLatestTaskRound === true)
        .map((line) => (line.profileId || line.key).trim().toUpperCase()),
    })
    const pruneCandidates = planConfirmedQualityPrune(entries, conditions)
    const offlineFavorites = plan.favorites.filter(
      (item) => item.liveStatus === 'offline',
    )
    const recheckCount = entries.filter(
      (item) =>
        item.liveStatus === 'recheck_needed' ||
        item.quality.status === 'invalidated_by_ip_change',
    ).length
    return {
      total: entries.length,
      publishable: plan.counts.totalSelected,
      publishFavorites: plan.counts.favorites,
      publishTested: plan.counts.testedAdded,
      excludedBadFavorites: plan.counts.excludedRejectedFavorites,
      offlineFavorites: offlineFavorites.length,
      recheckCount,
      pruneCount: pruneCandidates.length,
      missingCurrentRoundEvidenceCount:
        archiveState.archive.missingCurrentRoundEvidenceCount ?? 0,
      taskRoundSource: archiveState.archive.taskRoundSource,
    }
  }, [archiveState?.archive, conditions])

  const handleImportFile =
    (target: 'base' | 'exit') => (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0]
      event.target.value = ''
      if (!file) return
      if (target === 'base') {
        void controller.importBaseFile(() => file.text())
      } else {
        void controller.importExitFile(() => file.text())
      }
    }

  const handleImportProviderFile = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    const providerName = activeProviderTargetRef.current
    if (!file || !providerName) return
    void controller.importProviderFile(
      providerName,
      () => file.text(),
      parseProviderNodesYaml,
    )
  }

  const handleCompose = () => {
    if (isAnyLoading || saving) return
    if (providerError) {
      controller.setComposeOutcome(null, providerError)
      return
    }
    if (!baseYaml.trim()) {
      controller.setComposeOutcome(
        null,
        t('profiles.modals.chainCompose.emptyBase'),
      )
      return
    }
    try {
      const base = parseProfileYaml(baseYaml)
      const exits = parseExitNodesYaml(exitYaml)
      const selectedProfileMeta =
        inheritedMeta ??
        (selectedUid
          ? (
              profileOptions.find((item) => item.uid === selectedUid) as
                | (IProfileItem & { composedMeta?: ComposedProfileMeta })
                | undefined
            )?.composedMeta ?? null
          : null)
      const composed = composeChainProfile(base, exits, {
        preferredGroup: preferredGroup.trim() || undefined,
        preferredGroupMode,
        providerNodes: providerNodes as Record<string, ClashProxyNode[]>,
        inheritedMeta: selectedProfileMeta ?? undefined,
        materializeProviders:
          manualProviderNames.length > 0
            ? new Set(manualProviderNames)
            : undefined,
      })
      controller.setComposeOutcome(composed, '')
    } catch (error) {
      controller.setComposeOutcome(
        null,
        error instanceof Error ? error.message : String(error),
      )
    }
  }

  const handleCopy = async () => {
    if (!controller.canExportOrSave() || !result) return
    await navigator.clipboard.writeText(result.yaml)
    showNotice.success(t('profiles.modals.chainCompose.copied'))
  }

  const handleDownload = () => {
    if (!controller.canExportOrSave() || !result) return
    const safeName = (
      outputName.trim() || t('profiles.modals.chainCompose.defaultOutputName')
    ).replace(/[\\/:*?"<>|]+/g, '_')
    const blob = new Blob([result.yaml], { type: 'text/yaml;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${safeName}.yaml`
    link.click()
    URL.revokeObjectURL(url)
  }

  const hasUnsatisfiedExternalProviders = Boolean(
    result &&
      result.externalFileDependencies.length > 0 &&
      baseSourceKind !== 'profile',
  )

  const handleSaveAsProfile = useLockFn(async () => {
    if (!controller.canExportOrSave() || hasUnsatisfiedExternalProviders) return
    const name =
      outputName.trim() || t('profiles.modals.chainCompose.defaultOutputName')
    const outcome = await controller.saveComposedProfile({
      saveFn: async (snapshot) => {
        const desc = `${snapshot.group} · A:${snapshot.frontNodes.length} · B:${snapshot.published.length}`
        const bridge = getStandaloneEngineBridge()
        await mutate(
          () =>
            typeof bridge?.saveComposedProfile === 'function'
              ? bridge.saveComposedProfile({
                  item: { type: 'local', name, desc },
                  fileData: snapshot.yaml,
                  composedMeta: snapshot.meta,
                })
              : createProfile(
                  {
                    type: 'local',
                    name,
                    desc,
                  },
                  snapshot.yaml,
                ),
          { id: 'create-composed-profile', errorNotice: false },
        )
      },
      onSaved,
      saveFailedMessage: t('profiles.modals.chainCompose.saveFailed'),
      refreshFailedMessage: t('profiles.modals.chainCompose.refreshFailed'),
    })
    if (outcome.ok) {
      showNotice.success(t('profiles.modals.chainCompose.saved'))
    }
  })

  const regionalCount = useMemo(
    () => (result ? result.frontNodes.filter(isRegionalFront).length : 0),
    [result],
  )
  const entryDns = useMemo(
    () => (result ? extractEntryDns(result.profile) : undefined),
    [result],
  )
  const protocolBreakdown = useMemo(() => {
    if (!result) return { ovpn: 0, https: 0 }
    let ovpn = 0
    let https = 0
    for (const node of result.published) {
      if (node.type.toLowerCase() === 'openvpn') ovpn += 1
      else https += 1
    }
    return { ovpn, https }
  }, [result])

  return (
    <BaseDialog
      open={open}
      title={t('profiles.modals.chainCompose.title')}
      contentSx={{ width: 680, maxWidth: '92vw', maxHeight: '76vh', pt: 1 }}
      cancelBtn={t('shared.actions.close')}
      disableOk
      onCancel={() => controller.closeDialog()}
      onClose={() => controller.closeDialog()}
    >
      <Stack spacing={1.5}>
        <Box
          sx={{
            p: 1.25,
            borderRadius: 2,
            background: 'var(--sub-card)',
            border: '1px solid var(--divider-color)',
          }}
        >
          <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 500 }}>
            {t('profiles.modals.chainCompose.qualityTitle')}
          </Typography>
          <Stack
            direction="row"
            spacing={1}
            useFlexGap
            sx={{ flexWrap: 'wrap' }}
          >
            <TextField
              size="small"
              type="number"
              label={t('profiles.modals.chainCompose.maxFraudScore')}
              value={conditions.maxFraudScore}
              onChange={(e) =>
                setConditions((prev) => ({
                  ...prev,
                  maxFraudScore: Math.max(
                    0,
                    Math.min(100, Number(e.target.value) || 0),
                  ),
                }))
              }
              sx={{ width: 112 }}
            />
            <TextField
              size="small"
              type="number"
              label={t('profiles.modals.chainCompose.minMbps')}
              value={conditions.minMbps}
              onChange={(e) =>
                setConditions((prev) => ({
                  ...prev,
                  minMbps: Math.max(0, Number(e.target.value) || 0),
                }))
              }
              sx={{ width: 145 }}
            />
            <TextField
              size="small"
              type="number"
              label={t('profiles.modals.chainCompose.maxDelayMs')}
              value={conditions.maxDelayMs}
              onChange={(e) =>
                setConditions((prev) => ({
                  ...prev,
                  maxDelayMs: Math.max(0, Number(e.target.value) || 0),
                }))
              }
              sx={{ width: 145 }}
            />
            <FormControl size="small" sx={{ minWidth: 140 }}>
              <InputLabel>
                {t('profiles.modals.chainCompose.publishMode')}
              </InputLabel>
              <Select
                label={t('profiles.modals.chainCompose.publishMode')}
                value={conditions.publishMode}
                onChange={(e) =>
                  setConditions((prev) => ({
                    ...prev,
                    publishMode: e.target.value as PublishMode,
                  }))
                }
              >
                <MenuItem value="combined">
                  {t('profiles.modals.chainCompose.publishModes.combined')}
                </MenuItem>
                <MenuItem value="tested">
                  {t('profiles.modals.chainCompose.publishModes.tested')}
                </MenuItem>
                <MenuItem value="favorites">
                  {t('profiles.modals.chainCompose.publishModes.favorites')}
                </MenuItem>
              </Select>
            </FormControl>
            <TextField
              size="small"
              type="number"
              label={t('profiles.modals.chainCompose.publishLimit')}
              value={conditions.publishLimit}
              onChange={(e) =>
                setConditions((prev) => ({
                  ...prev,
                  publishLimit: Math.max(
                    1,
                    Math.min(100, Number(e.target.value) || 1),
                  ),
                }))
              }
              sx={{ width: 96 }}
            />
            <FormControlLabel
              control={
                <Switch
                  checked={conditions.requireResidential}
                  onChange={(_, checked) =>
                    setConditions((prev) => ({
                      ...prev,
                      requireResidential: checked,
                    }))
                  }
                />
              }
              label={t('profiles.modals.chainCompose.requireResidential')}
            />
          </Stack>

          {qualitySummary ? (
            <Stack
              direction="row"
              spacing={0.75}
              useFlexGap
              sx={{ mt: 1.25, flexWrap: 'wrap' }}
            >
              <Chip
                size="small"
                label={`${t('profiles.modals.chainCompose.statTotal')}: ${qualitySummary.total}`}
              />
              <Chip
                size="small"
                color="success"
                variant="outlined"
                label={
                  conditions.publishMode === 'combined'
                    ? `${t('profiles.modals.chainCompose.statPublishable')}: ${qualitySummary.publishable} (${qualitySummary.publishFavorites}+${qualitySummary.publishTested})`
                    : `${t('profiles.modals.chainCompose.statPublishable')}: ${qualitySummary.publishable}`
                }
              />
              {qualitySummary.excludedBadFavorites > 0 ? (
                <Chip
                  size="small"
                  color="warning"
                  variant="outlined"
                  label={`${t('profiles.modals.chainCompose.statExcludedBadFav')}: ${qualitySummary.excludedBadFavorites}`}
                />
              ) : null}
              {qualitySummary.missingCurrentRoundEvidenceCount > 0 ? (
                <Chip
                  size="small"
                  color="warning"
                  variant="outlined"
                  label={`${t('profiles.modals.chainCompose.statMissingRoundEvidence')}: ${qualitySummary.missingCurrentRoundEvidenceCount}`}
                />
              ) : null}
              <Chip
                size="small"
                color="primary"
                variant="outlined"
                label={`${t('profiles.modals.chainCompose.statOfflineFav')}: ${qualitySummary.offlineFavorites}`}
              />
              <Chip
                size="small"
                color="warning"
                variant="outlined"
                label={`${t('profiles.modals.chainCompose.statRecheck')}: ${qualitySummary.recheckCount}`}
              />
              <Chip
                size="small"
                color={qualitySummary.pruneCount > 0 ? 'error' : 'default'}
                variant="outlined"
                label={`${t('profiles.modals.chainCompose.statPrune')}: ${qualitySummary.pruneCount}`}
              />
            </Stack>
          ) : (
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{ display: 'block', mt: 1 }}
            >
              {t('profiles.modals.chainCompose.noArchive')}
            </Typography>
          )}
        </Box>

        <Stack
          direction="row"
          spacing={1}
          sx={{ alignItems: 'center', flexWrap: 'wrap' }}
        >
          <FormControl size="small" sx={{ minWidth: 220, flex: 1 }}>
            <InputLabel>
              {t('profiles.modals.chainCompose.selectProfile')}
            </InputLabel>
            <Select
              label={t('profiles.modals.chainCompose.selectProfile')}
              value={selectedUid}
              onChange={(e) => void controller.selectProfile(e.target.value)}
            >
              {profileOptions.map((item) => (
                <MenuItem key={item.uid ?? item.name} value={item.uid ?? ''}>
                  {item.name || item.uid}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <Button
            size="small"
            variant="outlined"
            startIcon={<UploadFileRounded />}
            onClick={() => baseFileInputRef.current?.click()}
          >
            {t('profiles.modals.chainCompose.loadFile')}
          </Button>
          <input
            ref={baseFileInputRef}
            type="file"
            accept=".yaml,.yml,.txt"
            hidden
            onChange={(e) => handleImportFile('base')(e)}
          />
        </Stack>

        {isAnyLoading && (
          <Typography variant="caption" color="text.secondary">
            {t('profiles.modals.chainCompose.loadingSource')}
          </Typography>
        )}

        <TextField
          size="small"
          multiline
          minRows={4}
          maxRows={7}
          label={t('profiles.modals.chainCompose.baseYamlLabel')}
          value={baseYaml}
          onChange={(e) => controller.editBaseYaml(e.target.value)}
          slotProps={{
            input: {
              sx: { fontFamily: 'monospace', fontSize: 12 },
            },
          }}
        />

        {parsedBaseMeta.externalProviders.length > 0 && (
          <Box
            sx={{
              p: 1,
              borderRadius: 1.5,
              background: 'var(--sub-card)',
              border: '1px solid var(--divider-color)',
            }}
          >
            <Typography
              variant="caption"
              sx={{ display: 'block', mb: 0.75, fontWeight: 500 }}
            >
              {t('profiles.modals.chainCompose.providerSectionTitle')}
            </Typography>
            {baseSourceKind !== 'profile' && (
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ display: 'block', mb: 0.75 }}
              >
                {t('profiles.modals.chainCompose.providerNoTrustedDir')}
              </Typography>
            )}
            <Stack spacing={0.5}>
              {parsedBaseMeta.externalProviders.map((prov) => {
                const isProvLoading = loadingProviders.includes(prov.name)
                const loadedCount = providerNodes[prov.name]?.length ?? 0
                return (
                  <Stack
                    key={prov.name}
                    direction="row"
                    spacing={1}
                    sx={{ alignItems: 'center', justifyContent: 'space-between' }}
                  >
                    <Typography variant="caption">
                      {prov.name} ({prov.type}) —{' '}
                      {isProvLoading
                        ? t('profiles.modals.chainCompose.providerLoading')
                        : loadedCount > 0
                          ? t('profiles.modals.chainCompose.providerLoaded', {
                              count: loadedCount,
                            })
                          : t('profiles.modals.chainCompose.providerUnloaded')}
                    </Typography>
                    <Button
                      size="small"
                      variant="outlined"
                      disabled={saving}
                      onClick={() => {
                        activeProviderTargetRef.current = prov.name
                        providerFileInputRef.current?.click()
                      }}
                    >
                      {t('profiles.modals.chainCompose.providerSelectFile')}
                    </Button>
                  </Stack>
                )
              })}
            </Stack>
            <input
              ref={providerFileInputRef}
              type="file"
              accept=".yaml,.yml,.txt"
              hidden
              onChange={handleImportProviderFile}
            />
          </Box>
        )}

        {providerError && <Alert severity="error">{providerError}</Alert>}

        <Stack spacing={0.75}>
          <Stack
            direction="row"
            sx={{ justifyContent: 'space-between', alignItems: 'center' }}
          >
            <Typography variant="caption" color="text.secondary">
              {t('profiles.modals.chainCompose.exitYamlLabel')}
            </Typography>
            <Button
              size="small"
              onClick={() => exitFileInputRef.current?.click()}
            >
              {t('profiles.modals.chainCompose.loadFile')}
            </Button>
            <input
              ref={exitFileInputRef}
              type="file"
              accept=".yaml,.yml,.txt"
              hidden
              onChange={(e) => handleImportFile('exit')(e)}
            />
          </Stack>
          <TextField
            size="small"
            multiline
            minRows={3}
            maxRows={6}
            placeholder="- name: 'HTTPS | JP Osaka | 203.0.113.21 | E5F60718'&#10;  type: http&#10;  server: jp-exit.example.test&#10;  port: 443&#10;  tls: true"
            value={exitYaml}
            onChange={(e) => controller.editExitYaml(e.target.value)}
            slotProps={{
              input: {
                sx: { fontFamily: 'monospace', fontSize: 12 },
              },
            }}
          />
        </Stack>

        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
          <FormControl size="small" sx={{ minWidth: 148 }}>
            <InputLabel>
              {t('profiles.modals.chainCompose.groupModeLabel')}
            </InputLabel>
            <Select
              label={t('profiles.modals.chainCompose.groupModeLabel')}
              value={preferredGroupMode}
              onChange={(e) => {
                const nextMode = e.target.value as PreferredGroupMode
                setPreferredGroupMode(nextMode)
                if (nextMode === 'auto') {
                  setPreferredGroup('')
                } else if (
                  nextMode === 'existing' &&
                  parsedBaseMeta.selectGroups.length > 0 &&
                  !parsedBaseMeta.selectGroups.includes(preferredGroup)
                ) {
                  setPreferredGroup(parsedBaseMeta.selectGroups[0])
                }
                controller.bumpInputVersion()
              }}
            >
              <MenuItem value="auto">
                {t('profiles.modals.chainCompose.groupModes.auto')}
              </MenuItem>
              <MenuItem value="existing">
                {t('profiles.modals.chainCompose.groupModes.existing')}
              </MenuItem>
              <MenuItem value="create">
                {t('profiles.modals.chainCompose.groupModes.create')}
              </MenuItem>
            </Select>
          </FormControl>

          {preferredGroupMode === 'existing' &&
          parsedBaseMeta.selectGroups.length > 0 ? (
            <FormControl size="small" sx={{ flex: 1, minWidth: 180 }}>
              <InputLabel>
                {t('profiles.modals.chainCompose.preferredGroup')}
              </InputLabel>
              <Select
                label={t('profiles.modals.chainCompose.preferredGroup')}
                value={preferredGroup}
                onChange={(e) => {
                  setPreferredGroup(e.target.value)
                  controller.bumpInputVersion()
                }}
              >
                {parsedBaseMeta.selectGroups.map((groupName) => (
                  <MenuItem key={groupName} value={groupName}>
                    {groupName}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          ) : preferredGroupMode !== 'auto' ? (
            <TextField
              size="small"
              sx={{ flex: 1, minWidth: 180 }}
              label={t('profiles.modals.chainCompose.preferredGroup')}
              value={preferredGroup}
              onChange={(e) => {
                setPreferredGroup(e.target.value)
                controller.bumpInputVersion()
              }}
            />
          ) : null}

          <TextField
            size="small"
            sx={{ flex: 1, minWidth: 180 }}
            label={t('profiles.modals.chainCompose.outputName')}
            value={outputName}
            onChange={(e) => setOutputName(e.target.value)}
          />
        </Stack>

        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
          <Button
            variant="contained"
            size="small"
            disabled={!controller.canCompose()}
            onClick={handleCompose}
          >
            {t('profiles.modals.chainCompose.compose')}
          </Button>
          {controller.canExportOrSave() && result && (
            <>
              <Button
                variant="outlined"
                size="small"
                startIcon={<ContentCopyRounded />}
                onClick={() => void handleCopy()}
              >
                {t('profiles.modals.chainCompose.copyYaml')}
              </Button>
              <Button
                variant="outlined"
                size="small"
                startIcon={<DownloadRounded />}
                onClick={handleDownload}
              >
                {t('profiles.modals.chainCompose.exportYaml')}
              </Button>
              <Button
                variant="contained"
                color="success"
                size="small"
                disabled={saving || hasUnsatisfiedExternalProviders}
                startIcon={<SaveRounded />}
                onClick={() => void handleSaveAsProfile()}
              >
                {t('profiles.modals.chainCompose.saveProfile')}
              </Button>
            </>
          )}
        </Stack>

        {hasUnsatisfiedExternalProviders && result && (
          <Alert severity="warning">
            {t('profiles.modals.chainCompose.providerExternalWarning', {
              providers: result.externalFileDependencies.join(', '),
            })}
          </Alert>
        )}

        {errorMsg && <Alert severity="error">{errorMsg}</Alert>}

        {result && (
          <Box
            sx={{
              p: 1.25,
              borderRadius: 2,
              background: 'var(--sub-card)',
              border: '1px solid var(--divider-color)',
            }}
          >
            <Stack
              direction="row"
              spacing={0.75}
              useFlexGap
              sx={{ mb: 1, flexWrap: 'wrap' }}
            >
              <Chip
                size="small"
                color="primary"
                label={`${t('profiles.modals.chainCompose.resultGroup')}: ${result.group}`}
              />
              <Chip
                size="small"
                label={`${t('profiles.modals.chainCompose.resultFront')}: ${result.frontNodes.length} (${t('profiles.modals.chainCompose.resultRegional')} ${regionalCount})`}
              />
              <Chip
                size="small"
                color="success"
                variant="outlined"
                label={`${t('profiles.modals.chainCompose.resultExits')}: ${result.published.length} (OVPN ${protocolBreakdown.ovpn} / HTTPS ${protocolBreakdown.https})`}
              />
              <Chip
                size="small"
                variant="outlined"
                label={`${t('profiles.modals.chainCompose.resultRules')}: ${(result.profile.rules ?? []).length}`}
              />
              {entryDns && (
                <Chip
                  size="small"
                  variant="outlined"
                  label={`${t('profiles.modals.chainCompose.resultDns')}: ${(entryDns.nameserver as string[]).length}`}
                />
              )}
            </Stack>
            <Box
              component="pre"
              sx={{
                m: 0,
                p: 1,
                maxHeight: 210,
                overflow: 'auto',
                borderRadius: 1.5,
                fontSize: 11.5,
                lineHeight: 1.45,
                fontFamily: 'monospace',
                background: 'var(--sub-veil)',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-all',
              }}
            >
              {result.yaml}
            </Box>
          </Box>
        )}
      </Stack>
    </BaseDialog>
  )
}
