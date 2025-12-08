package artifixal.paseto4jutils;

import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.TemporalAccessor;
import java.util.HashMap;
import java.util.function.Function;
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
     * @return Entity which issued the token, or null if claim is absent.
     */
    public String getIssuer(){
        return get("iss");
    }
    
    /**
     * @return About who is the token, or null if claim is absent.
     */
    public String getSubject(){
        return get("sub");
    }
    
    /**
     * @return Recipient or system for who is the token valid. Null if claim is absent.
     */
    public String getAudience(){
        return get("aud");
    }
    
    /**
     * @return Expiration formatted as a string, or null if claim is absent.
     */
    public String getExpirationAsString(){
        return get("exp");
    }
    
    /**
     * @param <T> Returned datetime object type.
     * @param temporalConsumer Function to consume temporal.
     * @param formatedDatetime String containing datetime.
     * 
     * @return Parsed datetime or null if absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim.
     */
    private<T> T parseOrNull(Function<TemporalAccessor,T> temporalConsumer,String formatedDatetime){
        if(formatedDatetime==null||formatedDatetime.isBlank())
            return null;
        TemporalAccessor temporal=DateTimeFormatter.ISO_DATE_TIME.parse(formatedDatetime);
        return temporalConsumer.apply(temporal);
    }
    
    /**
     * @return When the token becomes invalid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getExpirationAsLocalDateTime() {
        return parseOrNull((t)->LocalDateTime.from(t),getExpirationAsString());
    }
    
    /**
     * @return When the token becomes invalid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code OffsetDateTime} eg datetime have no offset.
     */
    public OffsetDateTime getExpirationAsOffsetDateTime(){
        return parseOrNull((t)->OffsetDateTime.from(t),getExpirationAsString());
    }
    
    /**
     * @return When the token becomes invalid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Expiraton claim 
     * into {@code ZonedDateTime} eg datetime have no time-zone.
     */
    public ZonedDateTime getExpirationAsZonedDateTime(){
        return parseOrNull((t)->ZonedDateTime.from(t),getExpirationAsString());
    }
    
    /**
     * @return The earliest time from which the token becomes valid, formatted as a string,
     * or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim.
     */
    public String getNotBeforeAsString(){
        return get("nbf");
    }
    
    /**
     * @return The earliest time from which the token becomes valid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getNotBeforeAsLocalDateTime(){
        return parseOrNull((t)->LocalDateTime.from(t),getNotBeforeAsString());
    }
    
    /**
     * @return The earliest time from which the token becomes valid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code OffsetDateTime} eg datetime have no offset.
     */
    public OffsetDateTime getNotBeforeAsOffsetDateTime(){
        return parseOrNull((t)->OffsetDateTime.from(t),getNotBeforeAsString());
    }
    
    /**
     * @return The earliest time from which the token becomes valid, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code ZonedDateTime} eg datetime have no time-zone.
     */
    public ZonedDateTime getNotBeforeAsZonedDateTime(){
        return parseOrNull((t)->ZonedDateTime.from(t),getNotBeforeAsString());
    }
    
    /**
     * @return When the token was created, or null if claim is absent. Formatted as a sting datetime.
     * 
     * @throws java.time.DateTimeException If unable to parse Issued At claim.
     */
    public String getIssuedAtAsString(){
        return get("iat");
    }
    
    /**
     * @return When the token was created, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code LocalDateTime}.
     */
    public LocalDateTime getIssuedAtAsLocalDateTime(){
        return parseOrNull((t)->LocalDateTime.from(t),getIssuedAtAsString());
    }
    
    /**
     * @return When the token was created, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code OffsetDateTime}.
     */
    public OffsetDateTime getIssuedAtAsOffsetDateTime(){
        return parseOrNull((t)->OffsetDateTime.from(t),getIssuedAtAsString());
    }
    
    /**
     * @return When the token was created, or null if claim is absent.
     * 
     * @throws java.time.DateTimeException If unable to parse Not Before claim 
     * into {@code ZonedDateTime}.
     */
    public ZonedDateTime getIssuedAtAsZonedDateTime(){
        return parseOrNull((t)->ZonedDateTime.from(t),getIssuedAtAsString());
    }
    
    /**
     * @return Unique token identifier or null if claim is absent.
     */
    public String getTokenID(){
        return get("jti");
    }
    
    /**
     * @return Key used for signing or encryption or null if claim is absent.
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
