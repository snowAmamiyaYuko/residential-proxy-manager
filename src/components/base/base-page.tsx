import { Typography } from '@mui/material'
import React, { ReactNode } from 'react'
import { useLocation, useNavigate } from 'react-router'

import { BaseErrorBoundary } from './base-error-boundary'

interface Props {
  title?: React.ReactNode // the page title
  header?: React.ReactNode // something behind title
  contentStyle?: React.CSSProperties
  children?: ReactNode
  full?: boolean
}

export const BasePage: React.FC<Props> = (props) => {
  const { title, header, contentStyle, full, children } = props
  const navigate = useNavigate()
  const location = useLocation()
  const showBackHome = location.pathname !== '/'

  return (
    <BaseErrorBoundary>
      <div className="base-page">
        <header data-tauri-drag-region="true" style={{ userSelect: 'none' }}>
          <div className="base-page-title-wrap">
            {showBackHome && (
              <button
                type="button"
                className="base-page-back"
                aria-label="返回首页"
                title="返回首页"
                onClick={() => void navigate('/')}
              >
                ← 首页
              </button>
            )}
            <Typography
              sx={{ fontSize: '15.5px', fontWeight: 500 }}
              data-tauri-drag-region="true"
            >
              {title}
            </Typography>
          </div>

          {header}
        </header>

        <div className={full ? 'base-container no-padding' : 'base-container'}>
          <section>
            <div className="base-content" style={contentStyle}>
              {children}
            </div>
          </section>
        </div>
      </div>
    </BaseErrorBoundary>
  )
}
