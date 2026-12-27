import { createRouter, createWebHistory } from 'vue-router'
import { store } from '../store'
import MainLayout from '../layouts/MainLayout.vue'

const routes = [
  { path: '/login', name: 'login', component: () => import('../views/Login.vue'), meta: { public: true } },
  {
    path: '/',
    component: MainLayout,
    redirect: '/guide',
    children: [
      { path: 'guide', name: 'guide', component: () => import('../views/Guide.vue'), meta: { titleKey: 'menu.guide', icon: 'Compass' } },
      { path: 'dashboard', name: 'dashboard', component: () => import('../views/Dashboard.vue'), meta: { titleKey: 'menu.dashboard', icon: 'Odometer' } },
      { path: 'trace', name: 'trace', component: () => import('../views/Trace.vue'), meta: { titleKey: 'menu.globalSearch', icon: 'Search' } },
      { path: 'analysis/:module', name: 'edge-analysis', component: () => import('../views/EdgeAnalysis.vue'), props: true, meta: { titleKey: 'menu.edgeAnalysis' } },
      { path: 'inspections', name: 'inspections', component: () => import('../views/Inspection.vue'), meta: { titleKey: 'menu.inspections', icon: 'Search' } },
      { path: 'patrol', name: 'patrol', component: () => import('../views/Patrol.vue'), meta: { titleKey: 'menu.patrol', icon: 'Aim' } },
      { path: 'patrol-reports', name: 'patrol-reports', component: () => import('../views/PatrolReports.vue'), meta: { titleKey: 'menu.patrolReports', icon: 'Tickets' } },
      { path: 'threat-domains', name: 'threat-domains', component: () => import('../views/ThreatDomains.vue'), meta: { titleKey: 'menu.threatDomains', icon: 'Notebook' } },
      { path: 'chat', name: 'chat', component: () => import('../views/Chat.vue'), meta: { titleKey: 'menu.chat', icon: 'ChatDotRound' } },
      { path: 'ai', name: 'ai-access', component: () => import('../views/AiAnalysis.vue'), meta: { titleKey: 'menu.aiGateway', icon: 'Cpu' } },
      { path: 'alerts', name: 'alerts', component: () => import('../views/Alerts.vue'), meta: { titleKey: 'menu.alerts', icon: 'Bell' } },
      { path: 'lba/login', name: 'lba-login', component: () => import('../views/lba/LoginBehavior.vue'), meta: { titleKey: 'menu.loginCenter', icon: 'User' } },
      { path: 'lba/user/:username', name: 'lba-user', component: () => import('../views/lba/UserDetail.vue'), meta: { titleKey: 'lba.detail.title' } },
      { path: 'blacklist-ip', name: 'blacklist-ip', component: () => import('../views/BlacklistIP.vue'), meta: { titleKey: 'menu.blacklistIp', icon: 'Lock' } },
      { path: 'blacklist-domain', name: 'blacklist-domain', component: () => import('../views/BlacklistDomain.vue'), meta: { titleKey: 'menu.blacklistDomain', icon: 'Link' } },
      { path: 'whitelist-ip', name: 'whitelist-ip', component: () => import('../views/WhitelistIP.vue'), meta: { titleKey: 'menu.whitelistIp', icon: 'Unlock' } },
      { path: 'devices', name: 'devices', component: () => import('../views/Devices.vue'), meta: { titleKey: 'menu.blockDevices', icon: 'Monitor' } },
      { path: 'plugins', name: 'plugins', component: () => import('../views/Plugins.vue'), meta: { titleKey: 'menu.plugins', icon: 'Grid' } },
      { path: 'policies', name: 'policies', component: () => import('../views/Policies.vue'), meta: { titleKey: 'menu.policies', icon: 'Setting' } },
      { path: 'tasks', name: 'tasks', component: () => import('../views/Tasks.vue'), meta: { titleKey: 'menu.tasks', icon: 'List' } },
      { path: 'audit', name: 'audit', component: () => import('../views/Audit.vue'), meta: { titleKey: 'menu.auditOps', icon: 'Document' } },
      { path: 'log-sources', name: 'logSources', component: () => import('../views/LogSources.vue'), meta: { titleKey: 'menu.logSources', icon: 'Connection' } },
      { path: 'system', name: 'system', component: () => import('../views/System.vue'), meta: { titleKey: 'menu.system', icon: 'Tools' } },
    ],
  },
  { path: '/:pathMatch(.*)*', redirect: '/guide' },
]

const router = createRouter({ history: createWebHistory(), routes })

router.beforeEach((to) => {
  if (to.meta.public) return true
  if (!store.token) return { path: '/login', query: { redirect: to.fullPath } }
  return true
})

export default router
