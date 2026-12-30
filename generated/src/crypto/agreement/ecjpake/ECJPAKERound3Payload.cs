namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The payload sent/received during the optional third round of a EC J-PAKE exchange,
 * which is for explicit key confirmation.
 * <p>
 * Each {@link ECJPAKEParticipant} creates and sends an instance
 * of this payload to the other {@link ECJPAKEParticipant}.
 * The payload to send should be created via
 * {@link ECJPAKEParticipant#createRound3PayloadToSend(BigInteger)}
 * <p>
 * Each {@link ECJPAKEParticipant} must also validate the payload
 * received from the other {@link ECJPAKEParticipant}.
 * The received payload should be validated via
 * {@link ECJPAKEParticipant#validateRound3PayloadReceived(ECJPAKERound3Payload, BigInteger)}
 */
public partial class EcjpakeRound3Payload {
	/*
	 * The id of the {@link ECJPAKEParticipant} who created/sent this payload.
	 */
	private readonly string participantId;

	/*
	 * The value of MacTag, as computed by round 3.
	 *
	 * @see ECJPAKEUtil#calculateMacTag
	 */
	private readonly BigInteger macTag;

	public EcjpakeRound3Payload(string participantId, BigInteger magTag) {
		this.participantId = participantId;
		this.macTag = magTag;
	}

	public virtual string GetParticipantId() {
		return participantId;
	}

	public virtual BigInteger GetMacTag() {
		return macTag;
	}
}
