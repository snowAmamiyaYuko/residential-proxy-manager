import { createContext, useEffect, useState } from 'react'

import {
  loadArchive,
  patrolStamp,
  selectDirectory,
  selectedFiles,
  sourceForDirectory,
  type Archive,
} from '@/services/line-archive'
import { useQuery } from '@/services/query-client'

type Source = Parameters<typeof loadArchive>[0]

interface Session {
  archive: Archive
  folder?: FileSystemDirectoryHandle
  stamp?: string
}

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
    let timer: ReturnType<typeof setTimeout>
    const check = async () => {
      if (cancelled) return
      try {
        if (!document.hidden) {
          const stamp = await patrolStamp(folder)
          if (!cancelled && stamp !== data.stamp) {
            const archive = await loadArchive(sourceForDirectory(folder))
            if (cancelled) return
            await mutate(
              (previous) =>
                previous === data ? { archive, folder, stamp } : previous,
              { revalidate: false },
            )
            return
          }
        }
      } catch {
        if (!cancelled) setFailed(true)
        return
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
      await mutate(
        async () => {
          const stamp = folder ? await patrolStamp(folder) : undefined
          const archive = await loadArchive(source)
          return { archive, folder, stamp }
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

  const folder = data?.folder
  return {
    archive: data?.archive,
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
