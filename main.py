import server
import authenticator

if __name__ == "__main__":    
    authServer = server.Server("example.com")
    authDevice = authenticator.Authenticator()
    
    #  - - - Registration - - - #
    
    # Registering user John   
    k_enc_nonce, k_enc = authDevice.register("example.com", "john")
    authServer.register_user_end("john", k_enc, k_enc_nonce)
    
    # Registering user Alice
    k_enc_nonce, k_enc = authDevice.register("example.com", "alice")
    authServer.register_user_end("alice", k_enc, k_enc_nonce)
    
    #  - - - Authentication - - - #
    
    # Authenticate user John
    
    ## Initiating authentication ceremony on "example.com"
    challenge = authServer.authenticate_user_start("john")
    
    ## Passing challenge to authenticator to create proof
    proof_nonce, proof, h_k_sym = authDevice.authenticate("example.com", "john", challenge)
    
    ## Verifying the proof
    verify = authServer.authenticate_user_end("john",h_k_sym, proof, proof_nonce)
    
    if verify:
        print("Authentication successful")
    else: 
        print("Authentication failed")
    
    
