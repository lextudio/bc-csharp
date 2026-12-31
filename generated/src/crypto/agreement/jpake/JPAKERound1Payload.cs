namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>The payload sent/received during the first round of a J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="JPakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="JPakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="JPakeParticipant.CreateRound1PayloadToSend"/>.
/// </para><para>
/// Each <see cref="JPakeParticipant"/> must also validate the payload
/// received from the other <see cref="JPakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="JPakeParticipant.ValidateRound1PayloadReceived"/>.</para>
/// </remarks>
public partial class JPakeRound1Payload {
	/// <summary>The id of the <see cref="JPakeParticipant"/> who created/sent this payload.</summary>
	private readonly string participantId;

	/// <summary>The value of g^x1</summary>
	private readonly BigInteger gx1;

	/// <summary>The value of g^x2</summary>
	private readonly BigInteger gx2;

	/// <summary>The zero knowledge proof for x1.</summary>
	/// <remarks>This is a two element array, containing {g^v, r} for x1.</remarks>
	private readonly BigInteger[] knowledgeProofForX1;

	/// <summary>The zero knowledge proof for x2.</summary>
	/// <remarks>This is a two element array, containing {g^v, r} for x2.</remarks>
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
