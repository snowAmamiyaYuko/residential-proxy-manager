import type { ReactNode } from 'react'
import { NavLink } from 'react-router'

import type { SortableItemRenderProps } from '@/components/base/sortable-item'
import { useVerge } from '@/hooks/use-verge'

interface Props {
  to: string
  children: string
  icon: ReactNode[]
  sortable?: SortableItemRenderProps
  onChoose: () => void
}
export function LayoutItem({ to, children, icon, sortable, onChoose }: Props) {
  const { verge } = useVerge()
  const compact = verge?.collapse_navbar
  const style = verge?.menu_icon
  const symbol =
    style === 'disable' && !compact ? null : icon[style === 'colorful' ? 1 : 0]
  return (
    <li ref={sortable?.ref} style={sortable?.style}>
      {sortable ? (
        <button type="button" ref={sortable.handleRef}>
          {symbol}
          {children}
        </button>
      ) : (
        <NavLink
          to={to}
          end
          onClick={onChoose}
          aria-label={children}
          title={compact ? children : undefined}
        >
          {symbol}
          {!compact && children}
        </NavLink>
      )}
    </li>
  )
}
