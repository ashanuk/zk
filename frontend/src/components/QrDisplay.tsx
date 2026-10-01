import { useEffect, useMemo, useState } from 'react'
import { qrFramesSvg } from '../wasmClient'

// Slow enough that the scanner (rqrr in wasm) catches every frame within a
// couple of loops, fast enough that a ~7-frame proof packet takes ~2 s.
const FRAME_INTERVAL_MS = 300

/** Shows `data` as zk-transport QR frames (FR-7a), cycling if there are several. */
export function QrDisplay({ data, label }: { data: Uint8Array; label: string }) {
  const urls = useMemo(
    () => qrFramesSvg(data).map((svg) => `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`),
    [data],
  )
  const [index, setIndex] = useState(0)

  useEffect(() => {
    if (urls.length < 2) return
    const id = setInterval(() => setIndex((i) => (i + 1) % urls.length), FRAME_INTERVAL_MS)
    return () => clearInterval(id)
  }, [urls])

  return (
    <figure className="qr">
      <img src={urls[index % urls.length]} alt={label} />
      <figcaption>
        {label}
        {urls.length > 1 && ` · frame ${(index % urls.length) + 1}/${urls.length}`}
      </figcaption>
    </figure>
  )
}
