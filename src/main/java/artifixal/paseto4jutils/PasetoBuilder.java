package artifixal.paseto4jutils;

import java.time.format.DateTimeFormatter;
import java.time.temporal.TemporalAccessor;
import java.util.HashMap;
import org.paseto4j.commons.Key;
import org.paseto4j.commons.PrivateKey;
import org.paseto4j.commons.Purpose;
import org.paseto4j.commons.SecretKey;
import org.paseto4j.commons.Version;
import org.paseto4j.version4.Paseto;
import tools.jackson.databind.ObjectMapper;

/**
 * Fluent PASETO token builder for paseto4j library.
 * 
 * @author ArtiFixal
 * 
 * @see https://https://github.com/nbaars/paseto4j
 */
public class PasetoBuilder {
    
    /**
     * Key used for token payload encryption or signing.
     */
    private final Key cryptoKey;
    
    /**
     * PASETO specification version.
     */
    private Version version;
    
    /**
     * Build token claims.
     */
    private final HashMap<String,String> claims;
    
    /**
     * PASETO token purpose.
     */
    private final Purpose purpose;
    
    private String footer="";

    private PasetoBuilder(Key cryptoKey,Version version,Purpose purpose){
        this.cryptoKey=cryptoKey;
        this.version=version;
        this.claims=new HashMap<>();
        this.purpose=purpose;
    }
    
    /**
     * Creates builder instance for local purpose PASETO token.
     * 
     * @param secretKey Key which will be used to encrypt the payload.
     */
    public static PasetoBuilder Local(SecretKey secretKey,Version version){
        return new PasetoBuilder(secretKey,version,Purpose.PURPOSE_LOCAL);
    }
    
    
    /**
     * Creates builder instance for public purpose PASETO token.
     * 
     * @param signKey Key which will be used to sign the payload.
     */
    public static PasetoBuilder Public(PrivateKey signKey,Version version){
        return new PasetoBuilder(signKey,version,Purpose.PURPOSE_PUBLIC);
    }
    
    /**
     * @return Ready to send token.
     */
    public String build(){
        return build("");
    }
    
    /**
     * @param implicitAssertion Assertion to be put in pre-authentication 
     * encoding (PAE).
     * 
     * @return Ready to send token.
     */
    public String build(String implicitAssertion){
        ObjectMapper mapper=new ObjectMapper();
        String payload=mapper.writeValueAsString(claims);
        switch(version){
            case V1->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version1.Paseto.encrypt((SecretKey)cryptoKey,payload,footer);
                else
                    return org.paseto4j.version1.Paseto.sign((PrivateKey)cryptoKey,payload,footer);
            }
            case V2->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version2.Paseto.encrypt((SecretKey)cryptoKey,payload,footer);
                else
                    return org.paseto4j.version2.Paseto.sign((PrivateKey)cryptoKey,payload,footer);
            }
            case V3->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version3.Paseto.encrypt((SecretKey)cryptoKey,payload,footer,implicitAssertion);
                else
                    return org.paseto4j.version3.Paseto.sign((PrivateKey)cryptoKey,payload,footer,implicitAssertion);
            }
            case V4->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return Paseto.encrypt((SecretKey)cryptoKey,payload,footer,implicitAssertion);
                else
                    return Paseto.sign((PrivateKey)cryptoKey,payload,footer,implicitAssertion);
            }
            default->
                throw new IllegalArgumentException("Unknown PASETO specification version");
        }
    }
    
    public PasetoBuilder set(String claimName,String claimValue){
        claims.put(claimName,claimValue);
        return this;
    }
    
    /**
     * @param issuer Entity which issued the token.
     */
    public PasetoBuilder setIssuer(String issuer){
        return set("iss",issuer);
    }
    
    /**
     * @param subject About who is the token.
     */
    public PasetoBuilder setSubject(String subject){
        return set("sub",subject);
    }
    
    /**
     * @param audience Recipient or system for who is the token valid.
     */
    public PasetoBuilder setAudience(String audience){
        return set("aud",audience);
    }
    
    /**
     * @return String formatted in ISO 8601 format with offset and zone 
     * if available.
     */
    private String formatDateTime(TemporalAccessor dateTime){
        return DateTimeFormatter.ISO_DATE_TIME.format(dateTime);
    }
    
    /**
     * @param expiration After when token is invalid.
     */
    public PasetoBuilder setExpiration(TemporalAccessor expiration){
        return set("exp",formatDateTime(expiration));
    }
    
    /**
     * @param notBefore Earliest time from which token becomes valid.
     */
    public PasetoBuilder setNotBefore(TemporalAccessor notBefore){
        return set("nbf",formatDateTime(notBefore));
    }
    
    /**
     * @param issuedAt When token was created.
     */
    public PasetoBuilder setIssuedAt(TemporalAccessor issuedAt){
        return set("iat",formatDateTime(issuedAt));
    }
    
    /**
     * @param tokenID Unique token identifier.
     */
    public PasetoBuilder setTokenID(String tokenID){
        return set("jti",tokenID);
    }
    
    /**
     * @param keyID Key used for signing or encryption.
     */
    public PasetoBuilder setKeyID(String keyID){
        return set("kid",keyID);
    }
    
    /**
     * @param footer Free-form optional footer (it doesn't need to be json).
     */
    public PasetoBuilder setFooter(String footer){
        this.footer=footer;
        return this;
    }
}
