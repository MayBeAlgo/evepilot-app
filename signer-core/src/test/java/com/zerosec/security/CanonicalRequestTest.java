package com.zerosec.security;

public class CanonicalRequestTest {

    public static void main(String[] args) {

        CanonicalRequest request = new CanonicalRequest("GET", "/path", null, "timestamp", "", "nonce");
       // CanonicalRequest request1 = new CanonicalRequest("POST", "/path", "query", null, "body", null);

        String result1 = request.toCanonicalString();
      //  String result2 = request1.toCanonicalString();

        System.out.println("Canonical String 1: " + result1);
      //  System.out.println("Canonical String 2: " + result2);
    }

}
