namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The payload sent/received during the explicit key confirmation stage of the protocol,
 * <p>
 * Both {@link OwlClient} and {@link OwlServer} create and send an instance
 * of this payload to the other.
 * The payload to send should be created via
 * {@link OwlClient#initiateKeyConfirmation(BigInteger)}
 * or {@link OwlServer#initiateKeyConfirmation(BigInteger)}.
 * <p>
 * Both {@link OwlClient} and {@link OwlServer} must also validate the payload
 * received from the other.
 * The received payload should be validated via
 * {@link OwlClient#validateKeyConfirmation(OwlKeyConfirmation, BigInteger)}
 * {@link OwlServer#validateKeyConfirmation(OwlKeyConfirmation, BigInteger)}
 */
public partial class OwlKeyConfirmation {
	/*
	 * The id of either {@link OwlClient} or {@link OwlServer} who created/sent this payload.
	 */
	private readonly string id;

	/*
	 * The value of MacTag, as computed by the key confirmation round.
	 *
	 * @see OwlUtil#calculateMacTag
	 */
	private readonly BigInteger macTag;

	/*
	 * Constructor of OwlKeyConfirmation
	 * @param id The identity of the sender
	 * @param magTag The key confirmation string
	 */
	public OwlKeyConfirmation(string id, BigInteger magTag) {
		this.id = id;
		this.macTag = magTag;
	}

	/*
	 * Get the identity of the sender
	 * @return The identity of the sender
	 */
	public virtual string GetId() {
		return id;
	}

	/*
	 * Get the MAC tag which serves as a key confirmation string
	 * @return The MAC tag
	 */
	public virtual BigInteger GetMacTag() {
		return macTag;
	}
}
