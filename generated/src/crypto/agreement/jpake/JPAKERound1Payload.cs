namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The payload sent/received during the first round of a J-PAKE exchange.
 * <p>
 * Each {@link JPAKEParticipant} creates and sends an instance
 * of this payload to the other {@link JPAKEParticipant}.
 * The payload to send should be created via
 * {@link JPAKEParticipant#createRound1PayloadToSend()}.
 * <p>
 * Each {@link JPAKEParticipant} must also validate the payload
 * received from the other {@link JPAKEParticipant}.
 * The received payload should be validated via
 * {@link JPAKEParticipant#validateRound1PayloadReceived(JPAKERound1Payload)}.
 */
public partial class JPakeRound1Payload {
	/*
	 * The id of the {@link JPAKEParticipant} who created/sent this payload.
	 */
	private readonly string participantId;

	/*
	 * The value of g^x1
	 */
	private readonly BigInteger gx1;

	/*
	 * The value of g^x2
	 */
	private readonly BigInteger gx2;

	/*
	 * The zero knowledge proof for x1.
	 * <p>
	 * This is a two element array, containing {g^v, r} for x1.
	 * </p>
	 */
	private readonly BigInteger[] knowledgeProofForX1;

	/*
	 * The zero knowledge proof for x2.
	 * <p>
	 * This is a two element array, containing {g^v, r} for x2.
	 * </p>
	 */
	private readonly BigInteger[] knowledgeProofForX2;

	public JPakeRound1Payload(string participantId, BigInteger gx1, BigInteger gx2, BigInteger[] knowledgeProofForX1, BigInteger[] knowledgeProofForX2) {
		JPakeUtilities.ValidateNotNull(participantId, "participantId");
		JPakeUtilities.ValidateNotNull(gx1, "gx1");
		JPakeUtilities.ValidateNotNull(gx2, "gx2");
		JPakeUtilities.ValidateNotNull(knowledgeProofForX1, "knowledgeProofForX1");
		JPakeUtilities.ValidateNotNull(knowledgeProofForX2, "knowledgeProofForX2");
		this.participantId = participantId;
		this.gx1 = gx1;
		this.gx2 = gx2;
		this.knowledgeProofForX1 = Arrays.CopyOf(knowledgeProofForX1, knowledgeProofForX1.Length);
		this.knowledgeProofForX2 = Arrays.CopyOf(knowledgeProofForX2, knowledgeProofForX2.Length);
	}

	public virtual string ParticipantId {
		get {
			return participantId;
		}
	}

	public virtual BigInteger Gx1 {
		get {
			return gx1;
		}
	}

	public virtual BigInteger Gx2 {
		get {
			return gx2;
		}
	}

	public virtual BigInteger[] KnowledgeProofForX1 {
		get {
			return Arrays.CopyOf(knowledgeProofForX1, knowledgeProofForX1.Length);
		}
	}

	public virtual BigInteger[] KnowledgeProofForX2 {
		get {
			return Arrays.CopyOf(knowledgeProofForX2, knowledgeProofForX2.Length);
		}
	}
}
