"""Bounded, length-prefixed JSON protocol for the network monitor."""
from __future__ import annotations
import json
import socket
import struct
from network_monitor.models import Message, MessageType

MAX_FRAME_BYTES = 1024 * 1024

def encode_message(message: Message, max_frame_bytes: int = MAX_FRAME_BYTES) -> bytes:
    data = json.dumps({
        'message_id': message.message_id,
        'message_type': message.message_type.name,
        'source_node': message.source_node,
        'destination_node': message.destination_node,
        'payload': message.payload,
        'term': message.term,
    }, allow_nan=False, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    if not 0 < len(data) <= max_frame_bytes:
        raise ValueError('Message exceeds frame limit or is empty')
    return struct.pack('!I', len(data)) + data

def read_exact(sock: socket.socket, count: int) -> bytes:
    if count < 0: raise ValueError('Negative read size')
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk: raise EOFError('Connection closed during frame')
        result.extend(chunk)
    return bytes(result)

def read_message(sock: socket.socket, max_frame_bytes: int = MAX_FRAME_BYTES) -> Message:
    (size,) = struct.unpack('!I', read_exact(sock, 4))
    if size < 1 or size > max_frame_bytes:
        raise ValueError('Invalid frame length')
    obj = json.loads(read_exact(sock, size).decode('utf-8'))
    if not isinstance(obj, dict) or set(obj) != {
        'message_id', 'message_type', 'source_node', 'destination_node', 'payload', 'term'
    }:
        raise ValueError('Invalid message envelope')
    if not isinstance(obj['message_id'], str) or not obj['message_id']:
        raise ValueError('Invalid message ID')
    if not isinstance(obj['source_node'], str) or not obj['source_node']:
        raise ValueError('Invalid source')
    if obj['destination_node'] is not None and not isinstance(obj['destination_node'], str):
        raise ValueError('Invalid destination')
    if not isinstance(obj['payload'], dict):
        raise ValueError('Invalid payload')
    if obj['term'] is not None and (type(obj['term']) is not int or obj['term'] < 0):
        raise ValueError('Invalid term')
    if not isinstance(obj['message_type'], str): raise ValueError('Invalid message type')
    try: kind = MessageType[obj['message_type']]
    except KeyError as exc: raise ValueError('Unknown message type') from exc
    return Message(obj['message_id'], kind, obj['source_node'],
                   obj['destination_node'], obj['payload'], obj['term'])
