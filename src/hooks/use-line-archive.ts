import { createContext, useCallback, useEffect, useRef, useState } from 'react'

import {
  findDiscoveredLine,
  getMountedArchive,
  loadArchive,
  mountForDirectory,
  selectDirectory,
  selectedFiles,
  type Archive,
  type LineRecord,
  type MountedArchive,
} from '@/services/line-archive'
import {
  getSharedLineEngineCoordinator,
  getTauriArchiveMount,
} from '@/services/line-engine-bridge'
import { revalidateQueries, useQuery } from '@/services/query-client'

type Source = Parameters<typeof loadArchive>[0]

interface Session {
  archive: Archive
  mount?: MountedArchive
  stamp?: string
  discovered?: LineRecord
}

const isPermissionError = (error: unknown) =>
  error instanceof DOMException &&
  (error.name === 'NotAllowedError' || error.name === 'SecurityError')

export function useLineArchive() {
  const [reading, setReading] = useState(false)
  const [failed, setFailed] = useState(false)
  const autoMountedRef = useRef(false)
  // D1 · P1-10: Monotonic read generation & active mount token so slower/older
  // archive reads can never overwrite newer completed reads or a switched/forgotten mount.
  const readSeqRef = useRef(0)
  const activeMountRef = useRef<MountedArchive | undefined>(undefined)
  const { data, mutate } = useQuery<Session | null>({
    queryKey: ['home-line-archive'],
    queryFn: () => null,
    revalidateOnMount: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })

  const read = useCallback(
    async (
      source: Source,
      mount?: MountedArchive,
      options?: { allowEmpty?: boolean },
    ) => {
      const seq = ++readSeqRef.current
      activeMountRef.current = mount
      setReading(true)
      try {
        const stamp = mount ? await mount.stamp() : undefined
        const archive = await loadArchive(source, {
          allowEmpty: Boolean(options?.allowEmpty),
        })
        if (seq !== readSeqRef.current || activeMountRef.current !== mount) {
          return
        }
        await mutate(
          (previous) => {
            const sameMount = Boolean(mount && previous?.mount === mount)
            const discovered = sameMount
              ? (findDiscoveredLine(previous?.archive, archive) ??
                previous?.discovered)
              : undefined
            return { archive, mount, stamp, discovered }
          },
          { revalidate: false },
        )
        if (seq === readSeqRef.current && activeMountRef.current === mount) {
          setFailed(false)
        }
      } catch {
        if (seq === readSeqRef.current && activeMountRef.current === mount) {
          setFailed(true)
        }
      } finally {
        if (seq === readSeqRef.current) {
          setReading(false)
        }
      }
    },
    [mutate],
  )

  useEffect(() => {
    if (autoMountedRef.current || data) return
    const hostMount = getMountedArchive() ?? getTauriArchiveMount()
    if (!hostMount) return
    autoMountedRef.current = true
    // R-P1-07: Only allow empty state directory for the recognized built-in engine mount.
    void read(hostMount.read, hostMount, { allowEmpty: true })
  }, [data, read])

  useEffect(() => {
    const mount = data?.mount
    if (!mount || reading) return
    let cancelled = false
    let failures = 0
    let timer: ReturnType<typeof setTimeout>
    const check = async () => {
      if (cancelled) return
      const startSeq = readSeqRef.current
      try {
        if (!document.hidden) {
          const stamp = await mount.stamp()
          failures = 0
          if (
            cancelled ||
            startSeq !== readSeqRef.current ||
            activeMountRef.current !== mount
          ) {
            return
          }
          setFailed(false)
          if (stamp !== data.stamp) {
            const isBuiltInHost =
              mount === getMountedArchive() ||
              mount === getTauriArchiveMount()
            const archive = await loadArchive(mount.read, {
              allowEmpty: isBuiltInHost,
            })
            if (
              cancelled ||
              startSeq !== readSeqRef.current ||
              activeMountRef.current !== mount
            ) {
              return
            }
            readSeqRef.current += 1
            await mutate(
              (previous) => {
                if (previous !== data) return previous
                const discovered =
                  findDiscoveredLine(previous.archive, archive) ??
                  previous.discovered
                return { archive, mount, stamp, discovered }
              },
              { revalidate: false },
            )
            return
          }
        }
      } catch (error) {
        if (
          cancelled ||
          startSeq !== readSeqRef.current ||
          activeMountRef.current !== mount
        ) {
          return
        }
        if (isPermissionError(error)) {
          setFailed(true)
          return
        }
        // Windows atomic file replacement can briefly fail reads; keep polling instead of stopping permanently.
        failures += 1
        if (failures >= 3) setFailed(true)
      }
      if (!cancelled) timer = setTimeout(check, 5000)
    }
    timer = setTimeout(check, 5000)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [data, mutate, reading])

  const choose = async (fallback: HTMLInputElement | null) => {
    try {
      const request = selectDirectory()
      if (!request) {
        fallback?.click()
        return
      }
      const folder = await request
      const mount = mountForDirectory(folder)
      await read(mount.read, mount)
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return
      fallback?.click()
    }
  }

  const clearDiscovered = useCallback(() => {
    void mutate(
      (previous) =>
        previous?.discovered
          ? { ...previous, discovered: undefined }
          : previous,
      { revalidate: false },
    )
  }, [mutate])

  // D1 · P1-10: Register the single refresh owner on the shared coordinator at
  // top-level (active even while Toolbox is closed) so each confirmed `(uid, revision)`
  // triggers AT MOST ONE archive read + query revalidation batch and manual
  // mutations can await that exact in-flight/completed promise without duplicating work.
  useEffect(() => {
    const coordinator = getSharedLineEngineCoordinator()
    if (!coordinator) return
    return coordinator.registerRefreshHandler(async (kind) => {
      const tasks: Promise<unknown>[] = []
      const mount =
        activeMountRef.current ?? getMountedArchive() ?? getTauriArchiveMount()
      if (mount) {
        const isBuiltIn =
          mount === getMountedArchive() || mount === getTauriArchiveMount()
        tasks.push(read(mount.read, mount, { allowEmpty: isBuiltIn }))
      }
      if (kind === 'publish') {
        tasks.push(
          revalidateQueries([
            ['getProfiles'],
            ['getProxyView'],
            ['getRuntimeConfig'],
          ]),
        )
      }
      await Promise.all(tasks)
    })
  }, [read])

  const mount = data?.mount
  return {
    archive: data?.archive,
    discovered: data?.discovered,
    clearDiscovered,
    reading,
    failed,
    choose,
    importFiles: (files: FileList) => read(selectedFiles(files)),
    refresh: mount
      ? () =>
          read(mount.read, mount, {
            allowEmpty:
              mount === getMountedArchive() ||
              mount === getTauriArchiveMount(),
          })
      : undefined,
    forget: () => {
      autoMountedRef.current = true
      readSeqRef.current += 1
      activeMountRef.current = undefined
      setFailed(false)
      void mutate(null, { revalidate: false })
    },
  }
}

export const LineArchiveContext = createContext<ReturnType<
  typeof useLineArchive
> | null>(null)
