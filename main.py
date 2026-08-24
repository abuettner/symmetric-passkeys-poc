import server
import authenticator

if __name__ == "__main__":    
    authServer = server.Server("example.com")
    authClient = authenticator.Authenticator()
    
    # Registration:
    # # Register user John   
    k_enc_nonce, k_enc = authClient.register("example.com", "john")
    authServer.register_user_end("john", k_enc, k_enc_nonce)
    
    # # Register user Alice
    k_enc_nonce, k_enc = authClient.register("example.com", "alice")
    authServer.register_user_end("alice", k_enc, k_enc_nonce)
    
    # Authentication:
    auth_data = authServer.authenticate_user_start("john") # AS -> AC
    
    # Signing
    auth_data_encrypted_nonce, auth_data_encrypted, h_k_sym = authClient.authenticate("example.com", "john", auth_data)
    
    # Server verifies the correctness of the signed auth data
    verify = authServer.authenticate_user_end("john",h_k_sym, auth_data_encrypted, auth_data_encrypted_nonce)
    
    print(verify)
    
    
