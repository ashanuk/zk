import { useEffect, useRef, useState } from 'react'
import { WasmQrReceiver } from '../wasmClient'

// Camera frames are downscaled before decoding; QR modules stay well above a
// pixel at this size and rqrr runs several times faster than at full res.
const MAX_SCAN_WIDTH = 640

/**
 * Reads zk-transport QR frames (FR-7a) from the device camera until a full
 * set is collected, then hands back the reassembled bytes.
 */
export function QrScanner({
  onResult,
  onCancel,
}: {
  onResult: (bytes: Uint8Array) => void
  onCancel: () => void
}) {
  const videoRef = useRef<HTMLVideoElement>(null)
  const [progress, setProgress] = useState<{ received: number; total: number }>({ received: 0, total: 0 })
  const [error, setError] = useState<string | null>(null)
  // Latest callback without restarting the camera when the parent re-renders.
  const onResultRef = useRef(onResult)
  useEffect(() => {
    onResultRef.current = onResult
  }, [onResult])
  // undefined outside a secure context (plain http:// on a LAN address).
  const cameraSupported = Boolean(navigator.mediaDevices?.getUserMedia)

  useEffect(() => {
    if (!cameraSupported) return

    let stopped = false
    let stream: MediaStream | null = null
    let timer: ReturnType<typeof setTimeout> | undefined
    const receiver = new WasmQrReceiver()
    const canvas = document.createElement('canvas')
    const ctx = canvas.getContext('2d', { willReadFrequently: true })

    function scan() {
      if (stopped) return
      const video = videoRef.current
      if (ctx && video && video.readyState >= video.HAVE_CURRENT_DATA && video.videoWidth > 0) {
        const scale = Math.min(1, MAX_SCAN_WIDTH / video.videoWidth)
        canvas.width = Math.round(video.videoWidth * scale)
        canvas.height = Math.round(video.videoHeight * scale)
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height)
        const { data } = ctx.getImageData(0, 0, canvas.width, canvas.height)
        if (receiver.scanRgba(canvas.width, canvas.height, new Uint8Array(data.buffer))) {
          const received = receiver.received()
          const total = receiver.total()
          setProgress({ received, total })
          if (received === total) {
            try {
              const bytes = receiver.payload()
              stopped = true
              onResultRef.current(bytes)
              return
            } catch {
              // inconsistent set; keep scanning
            }
          }
        }
      }
      // Schedule after the work, so slow decodes never pile up.
      timer = setTimeout(scan, 60)
    }

    navigator.mediaDevices
      .getUserMedia({ video: { facingMode: 'environment' }, audio: false })
      .then((s) => {
        if (stopped) {
          s.getTracks().forEach((t) => t.stop())
          return
        }
        stream = s
        const video = videoRef.current
        if (video) {
          video.srcObject = s
          void video.play()
        }
        scan()
      })
      .catch((e: unknown) => setError(`Could not open the camera: ${e instanceof Error ? e.message : String(e)}`))

    return () => {
      stopped = true
      clearTimeout(timer)
      stream?.getTracks().forEach((t) => t.stop())
      receiver.free()
    }
  }, [cameraSupported])

  const shownError = cameraSupported
    ? error
    : 'Camera unavailable. Browsers only allow camera access on https:// or http://localhost pages.'

  return (
    <div className="scanner">
      {shownError ? (
        <p className="status-error">{shownError}</p>
      ) : (
        <>
          <div className="viewfinder">
            <video ref={videoRef} muted playsInline />
            <span className="live" aria-hidden="true">
              Live
            </span>
          </div>
          <p className="hint">
            Point the camera at the QR code.
            {progress.total > 1 && ` Captured ${progress.received}/${progress.total} frames…`}
          </p>
        </>
      )}
      <div className="actions">
        <button className="btn-secondary" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  )
}
