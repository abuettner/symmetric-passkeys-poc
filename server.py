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
            "tmp_auth_data": [32]        
        } 
        
        return []
        
    def authenticate_user_start(self,u_name:str) -> bytes: 
        challenge = os.urandom(32) 
        auth_data = challenge
        self.user_db[u_name]["tmp_auth_data"] = auth_data
        return auth_data # Authenticator data to be signed including challenge
    
    def authenticate_user_end(self,u_name:str, h_k_sym:bytes, auth_data_encrypted:bytes, auth_data_encrypted_nonce) -> bool: 
        tmp_auth_data = self.user_db[u_name]["tmp_auth_data"] # The expected auth_data
        self.user_db[u_name]["tmp_auth_data"] = [32]
        
        # Derive k_sym
        k_sym = crypto.aes_decrypt(h_k_sym, self.user_db[u_name]["k_enc_nonce"], self.user_db[u_name]["k_enc"])
        
        # Derive challenge
        auth_data_decrypted = crypto.aes_decrypt(k_sym, auth_data_encrypted_nonce, auth_data_encrypted)
        
        # Verify correctness of auth_data_decrypted
        if auth_data_decrypted == tmp_auth_data:
            return True
        
        return False