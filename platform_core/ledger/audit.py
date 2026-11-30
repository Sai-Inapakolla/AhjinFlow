"""
AhjinFlow Audit Ledger (TDS v1.6.6 §7.1)
Immutable append-only HMAC-SHA256 chained audit blocks with RFC 8785 canonicalization.
H_i = HMAC-SHA256(K_ledger, len(H_{i-1}) || H_{i-1} || len(seq_i) || seq_i || len(E_i) || E_i)
"""

import hmac
import hashlib
import json
import time
from typing import Dict, Any, List, Optional
from pathlib import Path

# Genesis block constant (TDS §7.1)
GENESIS_HASH = hashlib.sha256(b"AHJINFLOW_GENESIS_BLOCK_V1").hexdigest()

def canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    """RFC 8785 deterministic JSON canonicalization: sorted keys, no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

class AuditLedger:
    def __init__(self, key: bytes, log_file: Optional[Path] = None):
        self.key = key
        self.log_file = log_file
        self.blocks = []
        self.head_hash = GENESIS_HASH
        self.head_seq = 0
        
        if log_file and log_file.exists():
            self._load()

    def append(self, action: str, details: Dict[str, Any]) -> Dict[str, Any]:
        """Appends a new audited action block to the chain."""
        self.head_seq += 1
        timestamp = time.time()
        
        entry = {
            "seq": self.head_seq,
            "timestamp": timestamp,
            "action": action,
            "details": details
        }
        
        # Canonicalize E_i (excluding hash)
        e_bytes = canonical_json_bytes(entry)
        
        # Length-prefixed HMAC chaining:
        # len(H_{i-1}) || H_{i-1} || len(seq_i) || seq_i || len(E_i) || E_i
        prev_hash_bytes = self.head_hash.encode('ascii')
        seq_bytes = str(self.head_seq).encode('ascii')
        
        msg = (
            len(prev_hash_bytes).to_bytes(4, 'big') + prev_hash_bytes +
            len(seq_bytes).to_bytes(4, 'big') + seq_bytes +
            len(e_bytes).to_bytes(4, 'big') + e_bytes
        )
        
        new_hash = hmac.new(self.key, msg, hashlib.sha256).hexdigest()
        self.head_hash = new_hash
        
        block = {
            "entry": entry,
            "prev_hash": prev_hash_bytes.decode('ascii'),
            "hash": new_hash
        }
        self.blocks.append(block)
        
        if self.log_file:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(block) + "\n")
                
        return block

    def verify_integrity(self) -> bool:
        """Verifies full hash chain validity from genesis to head."""
        current_hash = GENESIS_HASH
        for block in self.blocks:
            entry = block["entry"]
            e_bytes = canonical_json_bytes(entry)
            
            prev_hash_bytes = block["prev_hash"].encode('ascii')
            seq_bytes = str(entry["seq"]).encode('ascii')
            
            if block["prev_hash"] != current_hash:
                return False
                
            msg = (
                len(prev_hash_bytes).to_bytes(4, 'big') + prev_hash_bytes +
                len(seq_bytes).to_bytes(4, 'big') + seq_bytes +
                len(e_bytes).to_bytes(4, 'big') + e_bytes
            )
            expected_hash = hmac.new(self.key, msg, hashlib.sha256).hexdigest()
            if block["hash"] != expected_hash:
                return False
            current_hash = expected_hash
            
        return True

    def _load(self):
        with open(self.log_file, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    block = json.loads(line)
                    self.blocks.append(block)
                    self.head_hash = block["hash"]
                    self.head_seq = block["entry"]["seq"]
