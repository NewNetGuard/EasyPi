import api from './client'
import { PTZCapabilities, PTZMode, PTZPreset } from '../types/ptz'

const base = (id: string) => `/cameras/${id}/ptz`

export interface PTZMoveBody {
  pan: number
  tilt: number
  zoom: number
  speed: number
  mode: PTZMode
}

export async function getCapabilities(id: string): Promise<PTZCapabilities> {
  const { data } = await api.get(`${base(id)}/capabilities`)
  return data
}

export async function move(id: string, body: PTZMoveBody) {
  const { data } = await api.post(`${base(id)}/move`, body)
  return data
}

export async function stop(id: string) {
  const { data } = await api.post(`${base(id)}/stop`, {})
  return data
}

export async function goHome(id: string) {
  const { data } = await api.post(`${base(id)}/home`, {})
  return data
}

export async function setHome(id: string) {
  const { data } = await api.post(`${base(id)}/home/set`, {})
  return data
}

export async function detect(id: string): Promise<PTZCapabilities> {
  const { data } = await api.post(`${base(id)}/detect`, {})
  return data
}

export interface DiscoveredCamera {
  ip: string
  onvif_port: number
  xaddr: string
  name: string
  hardware: string
}

export interface RtspOnlyHost {
  ip: string
  rtsp_port: number
}

export interface DiscoverResult {
  devices: DiscoveredCamera[]
  count: number
  rtsp_only: RtspOnlyHost[]
  scanned: number
}

// Find cameras (admin): WS-Discovery on EasyPi's own segment, plus a directed
// scan of an optional target — an IP, a range (192.168.1.10-50) or a subnet
// (192.168.1.0/24) — for cameras on another subnet or without multicast.
export async function discoverCameras(target?: string): Promise<DiscoverResult> {
  const { data } = await api.post(`/cameras/discover`, target ? { target } : {})
  return { rtsp_only: [], scanned: 0, ...data }
}

export async function setAdapter(id: string, adapter: string): Promise<PTZCapabilities> {
  const { data } = await api.post(`${base(id)}/adapter`, { adapter })
  return data
}

export async function getPresets(id: string): Promise<{ presets: PTZPreset[] }> {
  const { data } = await api.get(`${base(id)}/presets`)
  return data
}

export async function gotoPreset(id: string, token: string) {
  const { data } = await api.post(`${base(id)}/presets/${encodeURIComponent(token)}/goto`, {})
  return data
}

export async function createPreset(id: string, name: string) {
  const { data } = await api.post(`${base(id)}/presets`, { name })
  return data
}

export async function deletePreset(id: string, token: string) {
  const { data } = await api.delete(`${base(id)}/presets/${encodeURIComponent(token)}`)
  return data
}
