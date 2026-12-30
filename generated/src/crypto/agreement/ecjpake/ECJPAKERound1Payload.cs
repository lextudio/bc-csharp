namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * The payload sent/received during the first round of a EC J-PAKE exchange.
 * <p>
 * Each {@link ECJPAKEParticipant} creates and sends an instance
 * of this payload to the other {@link ECJPAKEParticipant}.
 * The payload to send should be created via
 * {@link ECJPAKEParticipant#createRound1PayloadToSend()}.
 * <p>
 * Each {@link ECJPAKEParticipant} must also validate the payload
 * received from the other {@link ECJPAKEParticipant}.
 * The received payload should be validated via
 * {@link ECJPAKEParticipant#validateRound1PayloadReceived(ECJPAKERound1Payload)}.
 */
public partial class EcjpakeRound1Payload {
	private readonly string participantId;

	/*
	 * The value of g^x1
	 */
	private readonly ECPoint gx1;

	/*
	 * The value of g^x2
	 */
	private readonly ECPoint gx2;

	/*
	 * The zero knowledge proof for x1.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x1.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX1;

	/*
	 * The zero knowledge proof for x2.
	 * <p>
	 * This is a class {@link ECSchnorrZKP} with two fields, containing {g^v, r} for x2.
	 * </p>
	 */
	private readonly ECSchnorrZkp knowledgeProofForX2;

	public EcjpakeRound1Payload(string participantId, ECPoint gx1, ECPoint gx2, ECSchnorrZkp knowledgeProofForX1, ECSchnorrZkp knowledgeProofForX2) {
		EcjpakeUtil.ValidateNotNull(participantId, "participantId");
		EcjpakeUtil.ValidateNotNull(gx1, "gx1");
		EcjpakeUtil.ValidateNotNull(gx2, "gx2");
		EcjpakeUtil.ValidateNotNull(knowledgeProofForX1, "knowledgeProofForX1");
		EcjpakeUtil.ValidateNotNull(knowledgeProofForX2, "knowledgeProofForX2");
		this.participantId = participantId;
		this.gx1 = gx1;
		this.gx2 = gx2;
		this.knowledgeProofForX1 = knowledgeProofForX1;
		this.knowledgeProofForX2 = knowledgeProofForX2;
	}

	public virtual string GetParticipantId() {
		return participantId;
	}

	public virtual ECPoint GetGx1() {
		return gx1;
	}

	public virtual ECPoint GetGx2() {
		return gx2;
	}

	public virtual ECSchnorrZkp GetKnowledgeProofForX1() {
		return knowledgeProofForX1;
	}

	public virtual ECSchnorrZkp GetKnowledgeProofForX2() {
		return knowledgeProofForX2;
	}
}
