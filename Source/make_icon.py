"""Generate the app's simple geometric icon; Python standard library only."""
from pathlib import Path
import math
import struct
import zlib

def chunk(name, data):
    return struct.pack('>I', len(data)) + name + data + struct.pack('>I', zlib.crc32(name + data) & 0xffffffff)

def png(size):
    pixels = bytearray()
    for y in range(size):
        pixels.append(0)
        for x in range(size):
            xx, yy = (x + .5) * 256 / size, (y + .5) * 256 / size
            dx, dy = max(abs(xx - 128) - 74, 0), max(abs(yy - 128) - 74, 0)
            distance = math.hypot(dx, dy)
            if distance > 47:
                color = (0, 0, 0, 0)
            else:
                color = (39, 78, 66, 255) if distance > 43 else (17, 28, 36, 255)
                bracket = (66 <= xx <= 80 and 72 <= yy <= 184) or (66 <= xx <= 103 and (72 <= yy <= 86 or 170 <= yy <= 184))
                bracket |= (176 <= xx <= 190 and 72 <= yy <= 184) or (153 <= xx <= 190 and (72 <= yy <= 86 or 170 <= yy <= 184))
                if bracket:
                    color = (120, 237, 193, 255)
            pixels.extend(color)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(bytes(pixels), 9)) + chunk(b'IEND', b'')

sizes = [16, 32, 48, 64, 256]
images = [png(size) for size in sizes]
offset = 6 + len(sizes) * 16
header = bytearray(struct.pack('<HHH', 0, 1, len(sizes)))
for size, image in zip(sizes, images):
    header.extend(struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(image), offset))
    offset += len(image)
(Path(__file__).parent / 'src/app.ico').write_bytes(bytes(header) + b''.join(images))
