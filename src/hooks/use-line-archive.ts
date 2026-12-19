import { createContext, useCallback, useEffect, useState } from 'react'

import {
  findDiscoveredLine,
  loadArchive,
  patrolStamp,
  selectDirectory,
  selectedFiles,
  sourceForDirectory,
  type Archive,
  type LineRecord,
} from '@/services/line-archive'
import { useQuery } from '@/services/query-client'

type Source = Parameters<typeof loadArchive>[0]

interface Session {
  archive: Archive
  folder?: FileSystemDirectoryHandle
  stamp?: string
  discovered?: LineRecord
}

const isPermissionError = (error: unknown) =>
  error instanceof DOMException &&
  (error.name === 'NotAllowedError' || error.name === 'SecurityError')

export function useLineArchive() {
  const [reading, setReading] = useState(false)
  const [failed, setFailed] = useState(false)
  const { data, mutate } = useQuery<Session | null>({
    queryKey: ['home-line-archive'],
    queryFn: () => null,
    revalidateOnMount: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })

  useEffect(() => {
    const folder = data?.folder
    if (!folder || reading) return
    let cancelled = false
    let failures = 0
    let timer: ReturnType<typeof setTimeout>
    const check = async () => {
      if (cancelled) return
      try {
        if (!document.hidden) {
          const stamp = await patrolStamp(folder)
          failures = 0
          if (!cancelled) setFailed(false)
          if (!cancelled && stamp !== data.stamp) {
            const archive = await loadArchive(sourceForDirectory(folder))
            if (cancelled) return
            await mutate(
              (previous) => {
                if (previous !== data) return previous
                const discovered =
                  findDiscoveredLine(previous.archive, archive) ??
                  previous.discovered
                return { archive, folder, stamp, discovered }
              },
              { revalidate: false },
            )
            return
          }
        }
      } catch (error) {
        if (cancelled) return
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

  const read = async (source: Source, folder?: FileSystemDirectoryHandle) => {
    setReading(true)
    try {
      const stamp = folder ? await patrolStamp(folder) : undefined
      const archive = await loadArchive(source)
      await mutate(
        (previous) => {
          const sameFolder = Boolean(folder && previous?.folder === folder)
          const discovered = sameFolder
            ? (findDiscoveredLine(previous?.archive, archive) ??
              previous?.discovered)
            : undefined
          return { archive, folder, stamp, discovered }
        },
        { revalidate: false },
      )
      setFailed(false)
    } catch {
      setFailed(true)
    } finally {
      setReading(false)
    }
  }

  const choose = async (fallback: HTMLInputElement | null) => {
    try {
      const request = selectDirectory()
      if (!request) {
        fallback?.click()
        return
      }
      const folder = await request
      await read(sourceForDirectory(folder), folder)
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

  const folder = data?.folder
  return {
    archive: data?.archive,
    discovered: data?.discovered,
    clearDiscovered,
    reading,
    failed,
    choose,
    importFiles: (files: FileList) => read(selectedFiles(files)),
    refresh: folder
      ? () => read(sourceForDirectory(folder), folder)
      : undefined,
    forget: () => {
      setFailed(false)
      void mutate(null, { revalidate: false })
    },
  }
}

export const LineArchiveContext = createContext<ReturnType<
  typeof useLineArchive
> | null>(null)
