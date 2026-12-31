namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Sm9Engine = Org.BouncyCastle.Crypto.Engines.Sm9Engine;
using Sm9kemGenerator = Org.BouncyCastle.Crypto.Kems.Sm9kemGenerator;

/// <summary>
/// An SM9 recipient's encryption public key: the identity together with the
/// encryption master public key from which the recipient point Q is derived
/// (GM/T 0044.4-2016). Obtained from
/// <see cref="Sm9EncMasterPublicKeyParameters.GetUserPublicKey"/> and passed to the
/// <see cref="Sm9kemGenerator"/> when encapsulating a key to a
/// given identity.
/// </summary>
/// <remarks>
/// It is also what <see cref="Sm9Engine"/> encrypts to.
/// Usage warning: an identity's key should be used for one of the two, but not for
/// both. Which of the two an identity's key is for is the KGC's to fix, by publishing a
/// separate hid for each function as it already does for the key exchange.
/// </remarks>
public partial class Sm9EncPublicKeyParameters : AsymmetricKeyParameter {
	private readonly Sm9EncMasterPublicKeyParameters masterPublicKey;

	private readonly byte[] identity;

	private readonly byte hid;

	internal Sm9EncPublicKeyParameters(Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity) : this(masterPublicKey, identity, Sm9EncMasterPrivateKeyParameters.Hid) {
	}

	internal Sm9EncPublicKeyParameters(Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid) : base(false) {
		Sm9SigPrivateKeyParameters.CheckContext(masterPublicKey, identity);
		this.masterPublicKey = masterPublicKey;
		this.identity = Arrays.Clone(identity);
		this.hid = hid;
	}

	public virtual Sm9EncMasterPublicKeyParameters MasterPublicKey {
		get {
			return masterPublicKey;
		}
	}

	public virtual byte[] Identity {
		get {
			return Arrays.Clone(identity);
		}
	}

	/// <summary>
	/// The private-key generation function identifier hid this public key's Q
	/// point is formed under - the KGC's published choice, <c>0x03</c> for a
	/// KEM / encryption recipient key.
	/// </summary>
	public virtual byte Hid {
		get {
			return hid;
		}
	}
}
