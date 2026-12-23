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
  parseExitNodesYaml,
  parseProfileYaml,
  type ComposedProfileResult,
} from '@/services/profile-composer'
import {
  createDefaultScreeningConditions,
  entriesFromArchive,
  planConfirmedQualityPrune,
  selectPublishPlan,
  type PublishMode,
  type ScreeningConditions,
} from '@/services/quality-library'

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

  const [open, setOpen] = useState(false)
  const [selectedUid, setSelectedUid] = useState('')
  const [baseYaml, setBaseYaml] = useState('')
  const [exitYaml, setExitYaml] = useState('')
  const [preferredGroup, setPreferredGroup] = useState('')
  const [outputName, setOutputName] = useState('')
  const [conditions, setConditions] = useState<ScreeningConditions>(() =>
    createDefaultScreeningConditions(),
  )
  const [result, setResult] = useState<ComposedProfileResult | null>(null)
  const [errorMsg, setErrorMsg] = useState('')
  const [saving, setSaving] = useState(false)

  const baseFileInputRef = useRef<HTMLInputElement>(null)
  const exitFileInputRef = useRef<HTMLInputElement>(null)

  const profileOptions = useMemo(
    () =>
      (profiles?.items ?? []).filter(
        (item) => item.type === 'local' || item.type === 'remote',
      ),
    [profiles?.items],
  )

  const loadProfileByUid = useLockFn(async (uid: string) => {
    setSelectedUid(uid)
    setErrorMsg('')
    setResult(null)
    if (!uid) return
    try {
      const content = await readProfileFile(uid)
      setBaseYaml(content)
    } catch {
      setErrorMsg(t('profiles.modals.chainCompose.readFailed'))
    }
  })

  const defaultProfileUid = profiles?.current || profileOptions[0]?.uid || ''

  useImperativeHandle(
    ref,
    () => ({
      open: () => {
        setOpen(true)
        setErrorMsg('')
        setResult(null)
        if (!outputName) {
          setOutputName(t('profiles.modals.chainCompose.defaultOutputName'))
        }
        if (defaultProfileUid && !baseYaml) {
          void loadProfileByUid(defaultProfileUid)
        }
      },
    }),
    [baseYaml, defaultProfileUid, loadProfileByUid, outputName, t],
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
    (target: 'base' | 'exit') =>
    async (event: ChangeEvent<HTMLInputElement>) => {
      const file = event.target.files?.[0]
      event.target.value = ''
      if (!file) return
      const text = await file.text()
      setErrorMsg('')
      setResult(null)
      if (target === 'base') {
        setSelectedUid('')
        setBaseYaml(text)
      } else {
        setExitYaml(text)
      }
    }

  const handleCompose = () => {
    setErrorMsg('')
    if (!baseYaml.trim()) {
      setErrorMsg(t('profiles.modals.chainCompose.emptyBase'))
      return
    }
    try {
      const base = parseProfileYaml(baseYaml)
      const exits = parseExitNodesYaml(exitYaml)
      const composed = composeChainProfile(base, exits, {
        preferredGroup: preferredGroup.trim() || undefined,
      })
      setResult(composed)
    } catch (error) {
      setResult(null)
      setErrorMsg(error instanceof Error ? error.message : String(error))
    }
  }

  const handleCopy = async () => {
    if (!result) return
    await navigator.clipboard.writeText(result.yaml)
    showNotice.success(t('profiles.modals.chainCompose.copied'))
  }

  const handleDownload = () => {
    if (!result) return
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

  const handleSaveAsProfile = useLockFn(async () => {
    if (!result) return
    setSaving(true)
    setErrorMsg('')
    try {
      const name =
        outputName.trim() || t('profiles.modals.chainCompose.defaultOutputName')
      await mutate(
        () =>
          createProfile(
            {
              type: 'local',
              name,
              desc: `${result.group} · A:${result.frontNodes.length} · B:${result.published.length}`,
            },
            result.yaml,
          ),
        { id: 'create-composed-profile', errorNotice: false },
      )
      await onSaved()
      showNotice.success(t('profiles.modals.chainCompose.saved'))
      setOpen(false)
    } catch (error) {
      setErrorMsg(
        error instanceof Error
          ? error.message
          : t('profiles.modals.chainCompose.saveFailed'),
      )
    } finally {
      setSaving(false)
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
      onCancel={() => setOpen(false)}
      onClose={() => setOpen(false)}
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
              onChange={(e) => void loadProfileByUid(e.target.value)}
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
            onChange={(e) => void handleImportFile('base')(e)}
          />
        </Stack>

        <TextField
          size="small"
          multiline
          minRows={4}
          maxRows={7}
          label={t('profiles.modals.chainCompose.baseYamlLabel')}
          value={baseYaml}
          onChange={(e) => {
            setBaseYaml(e.target.value)
            setResult(null)
          }}
          slotProps={{
            input: {
              sx: { fontFamily: 'monospace', fontSize: 12 },
            },
          }}
        />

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
              onChange={(e) => void handleImportFile('exit')(e)}
            />
          </Stack>
          <TextField
            size="small"
            multiline
            minRows={3}
            maxRows={6}
            placeholder="- name: 'HTTPS | JP Osaka | 203.0.113.21 | E5F60718'&#10;  type: http&#10;  server: jp-exit.example.test&#10;  port: 443&#10;  tls: true"
            value={exitYaml}
            onChange={(e) => {
              setExitYaml(e.target.value)
              setResult(null)
            }}
            slotProps={{
              input: {
                sx: { fontFamily: 'monospace', fontSize: 12 },
              },
            }}
          />
        </Stack>

        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
          <TextField
            size="small"
            sx={{ flex: 1, minWidth: 200 }}
            label={t('profiles.modals.chainCompose.preferredGroup')}
            value={preferredGroup}
            onChange={(e) => {
              setPreferredGroup(e.target.value)
              setResult(null)
            }}
          />
          <TextField
            size="small"
            sx={{ flex: 1, minWidth: 200 }}
            label={t('profiles.modals.chainCompose.outputName')}
            value={outputName}
            onChange={(e) => setOutputName(e.target.value)}
          />
        </Stack>

        <Stack direction="row" spacing={1} useFlexGap sx={{ flexWrap: 'wrap' }}>
          <Button variant="contained" size="small" onClick={handleCompose}>
            {t('profiles.modals.chainCompose.compose')}
          </Button>
          {result && (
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
                disabled={saving}
                startIcon={<SaveRounded />}
                onClick={() => void handleSaveAsProfile()}
              >
                {t('profiles.modals.chainCompose.saveProfile')}
              </Button>
            </>
          )}
        </Stack>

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
