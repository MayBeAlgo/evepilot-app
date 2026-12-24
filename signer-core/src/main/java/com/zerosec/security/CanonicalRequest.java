package com.zerosec.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

public class CanonicalRequest {
    /*
    * Converts all the request related metadata into
    * standardized string format.
    * HMACSigner is deterministic, so the canonical text must not be
    * changed after construction.
    *
    * using java.security.MessageDigest for hashing
    * */

    //Fields
    private final String method;
    private final String path;
    private final String query;
    private final String timestamp;
    private final String nonce;
    private final String bodyHash;

    public CanonicalRequest(String method,String path, String query, String timestamp, String body, String nonce){
        this.method = Objects.requireNonNull(method,"method can not be null");
        this.path = Objects.requireNonNull(path,"path can not be null");
        this.query = queryCheck(query);
        this.timestamp = Objects.requireNonNull(timestamp,"timestamp can not be null");
        this.nonce = Objects.requireNonNull(nonce,"nonce can not be null");
        this.bodyHash = getBodyHash(body);

        //check for non-negotiable empty values
        if(method.isEmpty() || path.isEmpty() || timestamp.isEmpty() || nonce.isEmpty())
        {
            throw new IllegalArgumentException("Method, path, timestamp and nonce cannot be null");
        }
    }


    /*
    * Calculates the hash of the request body
    * @param body the request body
    * @return the hash of the request body
    */
    private String getBodyHash(String body) {

        // Implementation for calculating body hash
        // Check both reference and value
        if(body!=null && !body.isEmpty())
        {
            try{
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hashBytes = digest.digest(body.getBytes(StandardCharsets.UTF_8));
                return HexFormat.of().formatHex(hashBytes);
            }
            catch(NoSuchAlgorithmException e)
            {
               throw new RuntimeException("SHA-256 algorithm not found", e);
            }
        }
        else{
            try{
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hashBytes = digest.digest("".getBytes(StandardCharsets.UTF_8));
                return HexFormat.of().formatHex(hashBytes);
            }
            catch(NoSuchAlgorithmException e)
            {
                throw new RuntimeException("SHA-256 algorithm not found", e);
            }
        }
    }

    /*
    * Checks the query parameter and returns an empty string if it is null
    * @return the query parameter or an empty string if it is null
    */
    private String queryCheck(String query)
    {
        if(query == null || query.isEmpty())
        {
            return "";
        }
        return query;
    }

    //Implementation for converting raw metadata into structured canonicalized string
    public String toCanonicalString()
    {

        /*
        * Converts the request metadata into a canonical string format
        * @return the canonical string
        */

        return method + "\n" +
                path + "\n" +
                query + "\n" +
                timestamp + "\n" +
                nonce + "\n" +
                bodyHash;
    }

    //Getter
    public String getForTestBodyHash(String body)
    {
        return getBodyHash(body);
    }
}
