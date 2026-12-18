import { DragDropProvider, KeyboardSensor, PointerSensor } from '@dnd-kit/react'
import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'

import { useVerge } from '@/hooks/use-verge'
import { useNavMenuOrder } from '@/pages/_layout/hooks'
import { navItems } from '@/pages/_navigation'

import { SortableItem } from '../base'

import { LayoutItem } from './layout-item'

const SENSORS = [PointerSensor, KeyboardSensor]

export function ClientNavigation({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const { verge, mutateVerge, patchVerge } = useVerge()
  const isCollapsed = verge?.collapse_navbar ?? false
  const [menuUnlocked, setMenuUnlocked] = useState(false)

  const handleMenuOrderOptimisticUpdate = useCallback(
    (order: string[]) => {
      mutateVerge((prev) => (prev ? { ...prev, menu_order: order } : prev))
    },
    [mutateVerge],
  )

  const handleMenuOrderPersist = useCallback(
    (order: string[]) => patchVerge({ menu_order: order }),
    [patchVerge],
  )

  const {
    menuOrder,
    navItemMap,
    handleMenuDragEnd,
    isDefaultOrder,
    resetMenuOrder,
  } = useNavMenuOrder({
    enabled: menuUnlocked,
    items: navItems,
    storedOrder: verge?.menu_order,
    onOptimisticUpdate: handleMenuOrderOptimisticUpdate,
    onPersist: handleMenuOrderPersist,
  })

  return (
    <nav className="tools-nav" aria-label={t('home.lines.menu')}>
      <DragDropProvider sensors={SENSORS} onDragEnd={handleMenuDragEnd}>
        <ul className="tools-pages">
          {menuOrder.map((path, index) => {
            const item = navItemMap.get(path)
            if (!item) return null
            const label = t(item.label).replace(
              /([\u3400-\u9FFF]) +(?=[\u3400-\u9FFF])/g,
              '$1',
            )
            if (!menuUnlocked)
              return (
                <LayoutItem
                  key={path}
                  to={path}
                  icon={item.icon}
                  onChoose={onClose}
                >
                  {label}
                </LayoutItem>
              )
            return (
              <SortableItem key={path} id={path} index={index}>
                {(sortable) => (
                  <LayoutItem
                    to={path}
                    icon={item.icon}
                    sortable={sortable}
                    onChoose={onClose}
                  >
                    {label}
                  </LayoutItem>
                )}
              </SortableItem>
            )
          })}
        </ul>
      </DragDropProvider>
      <div className="tools-commands">
        <Link to="/proxies" state={{ chainEditor: true }} onClick={onClose}>
          {t('home.lines.proxies')}
        </Link>
        <Link to="/tools" onClick={onClose}>
          {t('home.lines.networkTools')}
        </Link>
        <button type="button" onClick={() => setMenuUnlocked(!menuUnlocked)}>
          {t(
            menuUnlocked
              ? 'layout.components.navigation.menu.lock'
              : 'layout.components.navigation.menu.unlock',
          )}
        </button>
        {menuUnlocked && (
          <button
            type="button"
            disabled={isDefaultOrder}
            onClick={() => void resetMenuOrder()}
          >
            {t('layout.components.navigation.menu.restoreDefaultOrder')}
          </button>
        )}
        <button
          type="button"
          onClick={() => void patchVerge({ collapse_navbar: !isCollapsed })}
        >
          {t(
            isCollapsed
              ? 'layout.components.navigation.menu.expandNavBar'
              : 'layout.components.navigation.menu.collapseNavBar',
          )}
        </button>
      </div>
    </nav>
  )
}
