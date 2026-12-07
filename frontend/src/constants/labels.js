// 全站共用的中文标签。
//
// 之前每个页面自己写映射：漏洞列表用 CRIT/HIGH/MED 缩写、情报库直接显示
// medium/high 原文、全局漏洞页用「严重/高危」。同一个概念三种写法，
// 用户看到的是「一会儿英文一会儿中文」。这里收成一份。

export const SEVERITY_LABEL = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
}

/** 严重度中文标签；未知值原样返回，不编造 */
export const severityLabel = (value) => SEVERITY_LABEL[value] || value || '—'

export const ACCESS_LABEL = {
  domain_admin: '域管理员',
  root: 'root',
  system: 'system',
  user: '普通用户',
  none: '无',
}

export const accessLabel = (value) => ACCESS_LABEL[value] || value || '—'

export const IMPACT_LABEL = {
  high: '高',
  medium: '中',
  low: '低',
  none: '无',
}

export const impactLabel = (value) => IMPACT_LABEL[value] || value || '—'
