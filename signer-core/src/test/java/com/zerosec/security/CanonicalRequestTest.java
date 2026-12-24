package com.zerosec.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class CanonicalRequestTest {

    @Test
    void toCanonicalString_formatsAllFieldsCorrectly() {
        CanonicalRequest perfectRequest = new CanonicalRequest("POST","/path/101","amount=5000","100:11:11","{body}","aus7634twgbeuydf6a");
        String prMatch = "POST"+"\n"+
                "/path/101"+"\n"+
                "amount=5000"+"\n"+
                "100:11:11"+"\n"+
                "aus7634twgbeuydf6a"+"\n"+
               perfectRequest.getForTestBodyHash("{body}");

        String prResult = perfectRequest.toCanonicalString();

        assertEquals(prResult,prMatch);
    }

    @Test
    void checkInputFormat()
    {
        //CanonicalRequest request = new CanonicalRequest(null,null,null,null,null,null);

        assertThrows(NullPointerException.class,() -> new CanonicalRequest(null,null,null,null,null,null));
        assertThrows(IllegalArgumentException.class,() -> new CanonicalRequest("","","","","",""));
    }
}