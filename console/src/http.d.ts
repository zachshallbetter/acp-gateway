export class ApiResponseError extends Error {
  status: number
  kind: string
}

export function readJsonResponse<T = Record<string, unknown>>(response: Response): Promise<T>
export function apiFetch<T = Record<string, unknown>>(path: string, init?: RequestInit): Promise<T>
