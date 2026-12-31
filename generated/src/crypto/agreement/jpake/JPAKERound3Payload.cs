namespace Org.BouncyCastle.Crypto.Agreement.JPake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// The payload sent/received during the optional third round of a J-PAKE exchange,
/// which is for explicit key confirmation.
/// </summary>
/// <remarks>
/// <para>
/// Each <see cref="JPakeParticipant"/> creates and sends an instance
/// of this payload to the other <see cref="JPakeParticipant"/>.
/// The payload to send should be created via
/// <see cref="JPakeParticipant.CreateRound3PayloadToSend"/>
/// </para><para>
/// Each <see cref="JPakeParticipant"/> must also validate the payload
/// received from the other <see cref="JPakeParticipant"/>.
/// The received payload should be validated via
/// <see cref="JPakeParticipant.ValidateRound3PayloadReceived"/></para>
/// </remarks>
public partial class JPakeRound3Payload {
	/// <summary>The id of the <see cref="JPakeParticipant"/> who created/sent this payload.</summary>
	private readonly string participantId;

	/// <summary>The value of MacTag, as computed by round 3.</summary>
	/// <seealso cref="JPakeUtilities.CalculateMacTag"/>
	private readonly BigInteger macTag;

	public JPakeRound3Payload(string participantId, BigInteger magTag) {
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
