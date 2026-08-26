import crypto
import os

class Server:
    
    def __init__(self,domain:str):
        self.domain = domain
        self.user_db = {}
        pass
    
    def register_user_end(self,u_name:str, k_enc:bytes, k_enc_nonce) -> bytes:
        self.user_db[u_name] = {
            "k_enc": k_enc,
            "k_enc_nonce": k_enc_nonce,  
            "challenge": [32]        
        } 
        
        return []
        
    def authenticate_user_start(self,u_name:str) -> bytes: 
        challenge = os.urandom(32) 
        self.user_db[u_name]["challenge"] = challenge
        return challenge # Challenge to be signed by the authenticator
    
    def authenticate_user_end(self,u_name:str, h_k_sym:bytes, proof:bytes) -> bool: 
        challenge = self.user_db[u_name]["challenge"] # The expected challenge
        self.user_db[u_name]["challenge"] = [32]
        
        # Derive k_sym
        k_sym = crypto.aes_decrypt(h_k_sym, self.user_db[u_name]["k_enc_nonce"], self.user_db[u_name]["k_enc"])
        
        # Verify proof
        return crypto.verify_mac(k_sym, proof, challenge)
        