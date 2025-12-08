package artifixal.paseto4jutils;

import java.security.SignatureException;
import java.util.HashMap;
import org.paseto4j.commons.Key;
import org.paseto4j.commons.PasetoException;
import org.paseto4j.commons.PublicKey;
import org.paseto4j.commons.Purpose;
import org.paseto4j.commons.SecretKey;
import org.paseto4j.commons.Version;
import static org.paseto4j.commons.Version.V1;
import static org.paseto4j.commons.Version.V2;
import static org.paseto4j.commons.Version.V3;
import static org.paseto4j.commons.Version.V4;
import org.paseto4j.version4.Paseto;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * PASETO token parser for paseto4j library.
 * 
 * @author ArtiFixal
 * 
 * @see https://https://github.com/nbaars/paseto4j
 */
public class PasetoParser {
    
    /**
     * Key used to decryption or signature verify.
     */
    private final Key cryptoKey;
    private final Purpose purpose;

    private PasetoParser(Key cryptoKey,Purpose purpose){
        this.cryptoKey=cryptoKey;
        this.purpose=purpose;
    }
    
    /**
     * @param secretKey Asymetric key to decrypt the token payload.
     * 
     * @return Parser for local purpose PASETO token.
     */
    public static PasetoParser Local(SecretKey secretKey){
        return new PasetoParser(secretKey,Purpose.PURPOSE_LOCAL);
    }
    
    /**
     * @param publicKey Key to verify the token signature.
     * 
     * @return Parser for public purpose PASETO token.
     */
    public static PasetoParser Public(PublicKey publicKey){
        return new PasetoParser(publicKey,Purpose.PURPOSE_PUBLIC);
    }
    
    /**
     * @param versionPart PASETO token part containing token version.
     * 
     * @return Version interpreted from version string.
     * @see Version
     */
    private Version getVersion(String versionPart){
        for(Version v:Version.values())
        {
            if(v.toString().equals(versionPart))
                return v;
        }
        throw new PasetoException("Token version not found");
    }
    
    /**
     * @param purposePart PASETO token part containing token purpose.
     * 
     * @return Purpose interpreted from version string.
     * @see Purpose
     */
    private Purpose getPurpose(String purposePart){
        for(Purpose p:Purpose.values())
        {
            if(p.toString().equals(purposePart))
                return p;
        }
        throw new PasetoException("Invalid purpose part of token");
    }
    
    /**
     * Parses token into object with retrievable claims.
     * 
     * <p>
     * <b>This does not check claims validity!</b>
     * 
     * @return Token parsed from given string.
     */
    public ParsedToken parse(String token){
        return parse(token,"");
    }
    
    /**
     * @return Processed payload from token.
     * 
     * @throws SignatureException If token signature is invalid.
     */
    private String getTokenPayload(Version version,String payload,String footer,String implicitAssertion) throws SignatureException{
        String message=version+"."+purpose+"."+payload;
        switch(version){
            case V1->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version1.Paseto.decrypt((SecretKey)cryptoKey,message,footer);
                else
                    return org.paseto4j.version1.Paseto.parse((PublicKey)cryptoKey,message,footer);
            }
            case V2->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version2.Paseto.decrypt((SecretKey)cryptoKey,message,footer);
                else
                    return org.paseto4j.version2.Paseto.parse((PublicKey)cryptoKey,message,footer);
            }
            case V3->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return org.paseto4j.version3.Paseto.decrypt((SecretKey)cryptoKey,message,footer,implicitAssertion);
                else
                    return org.paseto4j.version3.Paseto.parse((PublicKey)cryptoKey,message,footer,implicitAssertion);
            }
            case V4->{
                if(purpose==Purpose.PURPOSE_LOCAL)
                    return Paseto.decrypt((SecretKey)cryptoKey,message,footer,implicitAssertion);
                else
                    return Paseto.parse((PublicKey)cryptoKey,message,footer,implicitAssertion);
            }
            default->
                throw new IllegalArgumentException("Unknown PASETO specification version");
        }
    }
    
    /**
     * Parses token into object with retrievable claims.
     * 
     * <p>
     * <b>This does not check claims validity!</b>
     * 
     * @param token Token string to be parsed.
     * @param implicitAssertion Assertion to be put in pre-authentication 
     * encoding (PAE).
     * 
     * @return Token parsed from given string.
     */
    public ParsedToken parse(String token,String implicitAssertion){
        try{
            final String[] tokenParts=token.split("\\.",-1);
            String footer="";
            if(tokenParts.length>4)
                throw new PasetoException("Valid token can't consist of more than 4 parts");
            else if(tokenParts.length>3)
                footer=tokenParts[3];
            Version tokenVersion=getVersion(tokenParts[0]);
            if(!implicitAssertion.isBlank()&&tokenVersion==Version.V1||tokenVersion==Version.V2)
                throw new PasetoException("ImplicitAssertion is introduced starting from v3 standard");
            Purpose tokenPurpose=getPurpose(tokenParts[1]);
            if(tokenPurpose!=purpose)
                throw new PasetoException("Token purpose mismatches with crypto key definition");
            String tokenPayload=getTokenPayload(tokenVersion,tokenParts[2],footer,implicitAssertion);
            ObjectMapper mapper=new ObjectMapper();
            HashMap<String,String> claims=mapper.readValue(tokenPayload,new TypeReference<HashMap<String,String>>() {});
            return new ParsedToken(tokenVersion,purpose,claims,footer);
        }catch(SignatureException e){
            throw new PasetoException("Token signature is invalid");
        }catch(JacksonException e){
            throw new PasetoException("Token is malformed");
        }
    }
}
