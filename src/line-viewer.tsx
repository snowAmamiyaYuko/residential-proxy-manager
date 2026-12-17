import { createRoot } from 'react-dom/client'

import { LineDashboard } from '@/components/home/line-dashboard'
import { lines } from '@/locales/zh/home.json'

const root = document.getElementById('root')
if (root) createRoot(root).render(<LineDashboard text={lines} />)
