# SAST test only: planted MD5 finding, do not merge
import hashlib

def branch_hash(password):
    return hashlib.md5(password.encode()).hexdigest()
