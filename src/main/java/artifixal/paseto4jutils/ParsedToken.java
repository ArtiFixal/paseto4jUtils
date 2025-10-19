package artifixal.paseto4jutils;

import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.TemporalAccessor;
import java.util.HashMap;
import org.paseto4j.commons.Purpose;
import org.paseto4j.commons.Version;

/**
 * Parsed PASETO token instance.
 * 
 * @author ArtiFixal
 */
public class ParsedToken {
    
    private Version version;
    private Purpose purpose;
    
    /**
     * Token claims.
     */
    private final HashMap<String,String> claims;
    
    /**
     * Optional free-from data.
     */
    private String footer;
    
    public ParsedToken(Version version,Purpose purpose,HashMap<String,String> claims){
        this(version,purpose,claims,"");
    }

    public ParsedToken(Version version,Purpose purpose,HashMap<String,String> claims,String footer){
        this.version=version;
        this.purpose=purpose;
        this.claims=claims;
        this.footer=footer;
    }
    
    /**
     * @param claimName Claim key to get.
     * 
     * @return Claim value, null if absent.
     */
    public String get(String claimName){
        return claims.get(claimName);
    }
    
    /**
     * @return Entity which issued the token.
     */
    public String getIssuer(){
        return get("iss");
    }
    
    /**
     * @return About who is the token.
     */
    public String getSubject(){
        return get("sub");
    }
    
    /**
     * @return Recipient or system for who is the token valid.
     */
    public String getAudience(){
        return get("aud");
    }
    
    /**
     * @return String formatted in ISO 8601 format with offget and zone 
     * if available.
     * 
     * @throws java.time.DateTimeException If unable to parse datetime.
     */
    private TemporalAccessor parseDateTime(String dateTime){
        return DateTimeFormatter.ISO_DATE_TIME.parse(dateTime);
    }
    
    /**
     * @return After when token is invalid.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim.
     */
    public TemporalAccessor getExpiration(){
        return parseDateTime(get("exp"));
    }
    
    /**
     * @return After when token is invalid.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getExpirationAsLocalDateTime() {
        return LocalDateTime.from(getExpiration());
    }
    
    /**
     * @return After when token is invalid.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code OffsetDateTime} eg datetime have no offset.
     */
    public OffsetDateTime getExpirationAsOffsetDateTime(){
        return OffsetDateTime.from(getExpiration());
    }
    
    /**
     * @return After when token is invalid.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code ZonedDateTime} eg datetime have no time-zone.
     */
    public ZonedDateTime getExpirationAsZonedDateTime(){
        return ZonedDateTime.from(getExpiration());
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim.
     */
    public TemporalAccessor getNotBefore(){
        return parseDateTime(get("nbf"));
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getNotBeforeAsLocalDateTime(){
        return LocalDateTime.from(getNotBefore());
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code OffsetDateTime} eg datetime have no offset.
     */
    public OffsetDateTime getNotBeforeAsOffsetDateTime(){
        return OffsetDateTime.from(getNotBefore());
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code ZonedDateTime} eg datetime have no time-zone.
     */
    public ZonedDateTime getNotBeforeAsZonedDateTime(){
        return ZonedDateTime.from(getNotBefore());
    }
    
    /**
     * @return When token was created.
     * 
     * @throws java.time.DateTimeException If unable to parse Issued At claim.
     */
    public TemporalAccessor getIssuedAt(){
        return parseDateTime(get("iat"));
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getIssuedAtAsLocalDateTime(){
        return LocalDateTime.from(getNotBefore());
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code OffsetDateTime}.
     */
    public OffsetDateTime getIssuedAtAsOffsetDateTime(){
        return OffsetDateTime.from(getNotBefore());
    }
    
    /**
     * @return Earliest time from which token becomes valid.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code ZonedDateTime}.
     */
    public ZonedDateTime getIssuedAtAsZonedDateTime(){
        return ZonedDateTime.from(getNotBefore());
    }
    
    /**
     * @return Unique token identifier.
     */
    public String getTokenID(){
        return get("jti");
    }
    
    /**
     * @return Key used for signing or encryption.
     */
    public String getKeyID(){
        return get("kid");
    }
    
    /**
     * @return Free-form optional footer. <b>Never null</b> value if no footer 
     * returns <b>empty string</b>.
     */
    public String getFooter(){
        return footer;
    }

    public Version getVersion(){
        return version;
    }

    public Purpose getPurpose(){
        return purpose;
    }
}
