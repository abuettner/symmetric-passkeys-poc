import server
import authenticator

if __name__ == "__main__":    
    authServer = server.Server("example.com")
    authClient = authenticator.Authenticator()
    
    #  - - - Registration - - - #
    # Register user John   
    k_enc_nonce, k_enc = authClient.register("example.com", "john")
    authServer.register_user_end("john", k_enc, k_enc_nonce)
    
    # Register user Alice
    k_enc_nonce, k_enc = authClient.register("example.com", "alice")
    authServer.register_user_end("alice", k_enc, k_enc_nonce)
    
    #  - - - Authentication - - - #
    challenge = authServer.authenticate_user_start("john")
    
    # Signing
    proof_nonce, proof, h_k_sym = authClient.authenticate("example.com", "john", challenge)
    
    # Verification
    verify = authServer.authenticate_user_end("john",h_k_sym, proof, proof_nonce)
    
    print(verify)
    
    
