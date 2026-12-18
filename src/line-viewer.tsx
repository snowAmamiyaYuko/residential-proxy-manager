import { createRoot } from 'react-dom/client'

import { LineDashboard } from '@/components/home/line-dashboard'
import { ClientFrame } from '@/components/layout/client-frame'
import { lines } from '@/locales/zh/home.json'

const root = document.getElementById('root')
if (root)
  createRoot(root).render(
    <ClientFrame text={lines}>
      <LineDashboard text={lines} />
    </ClientFrame>,
  )
