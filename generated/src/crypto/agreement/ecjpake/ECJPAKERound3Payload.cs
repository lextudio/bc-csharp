namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The payload sent/received during the optional third round of a EC J-PAKE exchange,
/// which is for explicit key confirmation.
/// </summary>
/// <remarks>
/// <para>
/// Each <see cref="EcjpakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="EcjpakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="EcjpakeParticipant.CreateRound3PayloadToSend"/>
/// </para><para>
/// Each <see cref="EcjpakeParticipant"/> must also validate the payload
/// received from the other <see cref="EcjpakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="EcjpakeParticipant.ValidateRound3PayloadReceived"/></para>
/// </remarks>
public partial class EcjpakeRound3Payload {
	/// <summary>The id of the <see cref="EcjpakeParticipant"/> who created/sent this payload.</summary>
	private readonly string participantId;

	/// <summary>The value of MacTag, as computed by round 3.</summary>
	/// <seealso cref="EcjpakeUtil.CalculateMacTag"/>
	private readonly BigInteger macTag;

	public EcjpakeRound3Payload(string participantId, BigInteger magTag) {
		this.participantId = participantId;
		this.macTag = magTag;
	}

	public virtual string ParticipantId {
		get {
			return participantId;
		}
	}

	public virtual BigInteger MacTag {
		get {
			return macTag;
		}
	}
}
