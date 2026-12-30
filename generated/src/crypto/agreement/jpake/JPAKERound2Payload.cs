namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * The payload sent/received during the second round of a J-PAKE exchange.
 * <p>
 * Each {@link JPAKEParticipant} creates and sends an instance
 * of this payload to the other {@link JPAKEParticipant}.
 * The payload to send should be created via
 * {@link JPAKEParticipant#createRound2PayloadToSend()}
 * <p>
 * Each {@link JPAKEParticipant} must also validate the payload
 * received from the other {@link JPAKEParticipant}.
 * The received payload should be validated via
 * {@link JPAKEParticipant#validateRound2PayloadReceived(JPAKERound2Payload)}
 */
public partial class JPakeRound2Payload {
	/*
	 * The id of the {@link JPAKEParticipant} who created/sent this payload.
	 */
	private readonly string participantId;

	/*
	 * The value of A, as computed during round 2.
	 */
	private readonly BigInteger a;

	/*
	 * The zero knowledge proof for x2 * s.
	 * <p>
	 * This is a two element array, containing {g^v, r} for x2 * s.
	 * </p>
	 */
	private readonly BigInteger[] knowledgeProofForX2s;

	public JPakeRound2Payload(string participantId, BigInteger a, BigInteger[] knowledgeProofForX2s) {
		JPakeUtilities.ValidateNotNull(participantId, "participantId");
		JPakeUtilities.ValidateNotNull(a, "a");
		JPakeUtilities.ValidateNotNull(knowledgeProofForX2s, "knowledgeProofForX2s");
		this.participantId = participantId;
		this.a = a;
		this.knowledgeProofForX2s = Arrays.CopyOf(knowledgeProofForX2s, knowledgeProofForX2s.Length);
	}

	public virtual string ParticipantId {
		get {
			return participantId;
		}
	}

	public virtual BigInteger A {
		get {
			return a;
		}
	}

	public virtual BigInteger[] KnowledgeProofForX2s {
		get {
			return Arrays.CopyOf(knowledgeProofForX2s, knowledgeProofForX2s.Length);
		}
	}
}
