import crypto

class Authenticator:
    
    def __init__(self):
        self.credentials = {}
        pass
    
    def register(self,domain: str,u_name: str)->bytes:
        if not domain in self.credentials.keys():
            self.credentials[domain] = {}
        
        k_sym = crypto.generate_key(16) # Symmetric key            
        h_k_sym = crypto.hash_sha256(k_sym) # Hash of the symmetric key
        k_enc_nonce, k_enc = crypto.aes_encrypt(h_k_sym, k_sym) # Encapsulation key
        
        self.credentials[domain][u_name] = {
            "k_sym": k_sym
        }
        
        return k_enc_nonce, k_enc
    
    def authenticate(self, domain:str, u_name:str, challenge: bytes) -> bytes:
        k_sym = self.credentials[domain][u_name]["k_sym"]
        proof_nonce, proof = crypto.aes_encrypt(k_sym, challenge)
        return proof_nonce, proof , crypto.hash_sha256(k_sym)