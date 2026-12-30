namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent/received during the second round of a EC J-PAKE exchange.
 * <p>
 * Each {@link ECJPAKEParticipant} creates and sends an instance
 * of this payload to the other {@link ECJPAKEParticipant}.
 * The payload to send should be created via
 * {@link ECJPAKEParticipant#createRound2PayloadToSend()}
 * <p>
 * Each {@link ECJPAKEParticipant} must also validate the payload
 * received from the other {@link ECJPAKEParticipant}.
 * The received payload should be validated via
 * {@link ECJPAKEParticipant#validateRound2PayloadReceived(ECJPAKERound2Payload)}
 */
public partial class EcjpakeRound2Payload {
	/*
	 * The id of the {@link ECJPAKEParticipant} who created/sent this payload.
	 */
	private readonly string participantId;

	/*
	 * The value of A, as computed during round 2.
	 */
	private readonly ECPoint a;

	/*
	 * The zero knowledge proof for x2 * s.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x2 * s.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX2s;

	public EcjpakeRound2Payload(string participantId, ECPoint a, ECSchnorrZkp knowledgeProofForX2s) {
		EcjpakeUtil.ValidateNotNull(participantId, "participantId");
		EcjpakeUtil.ValidateNotNull(a, "a");
		EcjpakeUtil.ValidateNotNull(knowledgeProofForX2s, "knowledgeProofForX2s");
		this.participantId = participantId;
		this.a = a;
		this.knowledgeProofForX2s = knowledgeProofForX2s;
	}

	public virtual string GetParticipantId() {
		return participantId;
	}

	public virtual ECPoint GetA() {
		return a;
	}

	public virtual ECSchnorrZkp GetKnowledgeProofForX2s() {
		return knowledgeProofForX2s;
	}
}
