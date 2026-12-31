namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>The payload sent/received during the second round of a EC J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="EcjpakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="EcjpakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="EcjpakeParticipant.CreateRound2PayloadToSend"/>
/// </para><para>
/// Each <see cref="EcjpakeParticipant"/> must also validate the payload
/// received from the other <see cref="EcjpakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="EcjpakeParticipant.ValidateRound2PayloadReceived"/></para>
/// </remarks>
public partial class EcjpakeRound2Payload {
	/// <summary>The id of the <see cref="EcjpakeParticipant"/> who created/sent this payload.</summary>
	private readonly string participantId;

	/// <summary>The value of A, as computed during round 2.</summary>
	private readonly ECPoint a;

	/// <summary>The zero knowledge proof for x2 * s.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x2 * s.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX2s;

	public EcjpakeRound2Payload(string participantId, ECPoint a, ECSchnorrZkp knowledgeProofForX2s) {
		EcjpakeUtil.ValidateNotNull(participantId, "participantId");
		EcjpakeUtil.ValidateNotNull(a, "a");
		EcjpakeUtil.ValidateNotNull(knowledgeProofForX2s, "knowledgeProofForX2s");
		this.participantId = participantId;
		this.a = a;
		this.knowledgeProofForX2s = knowledgeProofForX2s;
	}

	public virtual string ParticipantId {
		get {
			return participantId;
		}
	}

	public virtual ECPoint A {
		get {
			return a;
		}
	}

	public virtual ECSchnorrZkp KnowledgeProofForX2s {
		get {
			return knowledgeProofForX2s;
		}
	}
}
