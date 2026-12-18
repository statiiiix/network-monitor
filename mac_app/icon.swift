// Draws the app icon: wifi waves with an amber alert dot.
// Usage: icon <output.png>

import AppKit

let image = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: 1024, pixelsHigh: 1024, bitsPerSample: 8,
    samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)

NSColor(red: 0.04, green: 0.36, blue: 0.39, alpha: 1).setFill()
NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824),
             xRadius: 185, yRadius: 185).fill()

let centre = NSPoint(x: 512, y: 330)
NSColor.white.setStroke()
for radius in [170.0, 290.0, 410.0] {
    let wave = NSBezierPath()
    wave.appendArc(withCenter: centre, radius: radius, startAngle: 48, endAngle: 132)
    wave.lineWidth = 62
    wave.lineCapStyle = .round
    wave.stroke()
}
NSColor(red: 1, green: 0.76, blue: 0.28, alpha: 1).setFill()
NSBezierPath(ovalIn: NSRect(x: 448, y: 266, width: 128, height: 128)).fill()

try! image.representation(using: .png, properties: [:])!
    .write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
