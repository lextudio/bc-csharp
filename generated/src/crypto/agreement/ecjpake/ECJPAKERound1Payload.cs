namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>The payload sent/received during the first round of a EC J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// Each <see cref="EcjpakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="EcjpakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="EcjpakeParticipant.CreateRound1PayloadToSend"/>.
/// </para><para>
/// Each <see cref="EcjpakeParticipant"/> must also validate the payload
/// received from the other <see cref="EcjpakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="EcjpakeParticipant.ValidateRound1PayloadReceived"/>.</para>
/// </remarks>
public partial class EcjpakeRound1Payload {
	private readonly string participantId;

	/// <summary>The value of g^x1</summary>
	private readonly ECPoint gx1;

	/// <summary>The value of g^x2</summary>
	private readonly ECPoint gx2;

	/// <summary>The zero knowledge proof for x1.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x1.</remarks>
	private readonly ECSchnorrZkp knowledgeProofForX1;

	/// <summary>The zero knowledge proof for x2.</summary>
	/// <remarks>This is a class <see cref="ECSchnorrZkp"/> with two fields, containing {g^v, r} for x2.</remarks>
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

	public virtual string ParticipantId {
		get {
			return participantId;
		}
	}

	public virtual ECPoint Gx1 {
		get {
			return gx1;
		}
	}

	public virtual ECPoint Gx2 {
		get {
			return gx2;
		}
	}

	public virtual ECSchnorrZkp KnowledgeProofForX1 {
		get {
			return knowledgeProofForX1;
		}
	}

	public virtual ECSchnorrZkp KnowledgeProofForX2 {
		get {
			return knowledgeProofForX2;
		}
	}
}
