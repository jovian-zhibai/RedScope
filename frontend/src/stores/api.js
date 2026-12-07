import axios from 'axios'

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// 把 axios 的技术错误翻成人话。
// 原来直接显示 err.message，用户看到的是 "timeout of 30000ms exceeded"、
// "Network Error" —— 客户不知道这是什么，也不知道该做什么。
function friendly(err) {
  const s = err.response?.status
  if (err.code === 'ECONNABORTED' || /timeout/i.test(err.message || '')) {
    return '请求超时，后端服务没有响应。请稍后重试，或联系管理员检查服务状态'
  }
  if (err.message === 'Network Error' || err.code === 'ERR_NETWORK') {
    return '无法连接后端服务。请确认服务已启动，或检查网络'
  }
  if (s === 401) return '登录已过期，请重新登录'
  if (s === 403) return '没有权限执行这个操作'
  if (s === 404) return err.response?.data?.detail || '请求的资源不存在'
  if (s === 409) return err.response?.data?.detail || '操作冲突，请刷新后重试'
  if (s === 413) return '文件太大'
  if (s === 422) {
    const d = err.response?.data?.detail
    if (Array.isArray(d)) {
      return '提交的数据不合法：' + d.map(x => `${(x.loc || []).slice(-1)[0]}: ${x.msg}`).join('；')
    }
    return typeof d === 'string' ? d : '提交的数据不合法'
  }
  if (s === 502 || s === 503 || s === 504) {
    return '后端服务暂时不可用，请稍后重试'
  }
  if (s >= 500) return err.response?.data?.detail || '服务端内部错误，请查看服务日志'
  // 后端给的 detail 本身就是人话，优先用
  const d = err.response?.data?.detail
  if (typeof d === 'string' && d) return d
  return err.message || '请求失败'
}

api.interceptors.response.use(
  (res) => res.data,
  (err) => {
    err.friendlyMessage = friendly(err)
    if (err.response?.status === 401) {
      const url = err.config?.url || ''
      if (!url.includes('/auth/login') && !url.includes('/portal/login')) {
        localStorage.removeItem('token')
        // V1 界面早就删了，还按 rs_ui_version 分流只会多跳一次；
        // 带上原路径，重新登录后不丢上下文。
        const here = window.location.pathname + window.location.search
        window.location.href = `/v2/login?redirect=${encodeURIComponent(here)}`
      }
    }
    return Promise.reject(err)
  }
)

export default api

export function logSessionActivity(projectId, action, detail = '') {
  const sessionId = sessionStorage.getItem(`rs_active_session_${projectId}`)
  if (!sessionId) return
  api.post(`/projects/${projectId}/sessions/${sessionId}/activity`, { action, detail }).catch(() => {})
}
