namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>The payload sent/received during the second round of a J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="JPakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="JPakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="JPakeParticipant.CreateRound2PayloadToSend"/>
/// </para><para>
/// Each <see cref="JPakeParticipant"/> must also validate the payload
/// received from the other <see cref="JPakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="JPakeParticipant.ValidateRound2PayloadReceived"/></para>
/// </remarks>
public partial class JPakeRound2Payload {
	/// <summary>The id of the <see cref="JPakeParticipant"/> who created/sent this payload.</summary>
	private readonly string participantId;

	/// <summary>The value of A, as computed during round 2.</summary>
	private readonly BigInteger a;

	/// <summary>The zero knowledge proof for x2 * s.</summary>
	/// <remarks>This is a two element array, containing {g^v, r} for x2 * s.</remarks>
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
