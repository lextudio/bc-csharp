namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// FAEST public key: encoded as <c>owfInput || owfOutput</c>.
/// Length matches <see cref="FaestParameters.PkSize"/>.
/// </summary>
public partial class FaestPublicKeyParameters : AsymmetricKeyParameter {
	private readonly FaestParameters parameters;

	private readonly byte[] publicKey;

	public FaestPublicKeyParameters(FaestParameters parameters, byte[] publicKey) : base(false) {
		if (publicKey.Length != parameters.PkSize) {
			throw new System.ArgumentException("public key length must be " + parameters.PkSize + ", got " + publicKey.Length);
		}
		this.parameters = parameters;
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] PublicKey {
		get {
			return Arrays.Clone(publicKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(publicKey);
		}
	}

	public virtual FaestParameters Parameters {
		get {
			return parameters;
		}
	}

	/// <summary>OWF input (the public OWF argument): first <c>owfInputSize</c> bytes.</summary>
	internal virtual byte[] GetOwfInput() {
		return Arrays.CopyOfRange(publicKey, 0, parameters.OwfInputSize);
	}

	/// <summary>OWF output (the public OWF image): remaining bytes after the input.</summary>
	internal virtual byte[] GetOwfOutput() {
		return Arrays.CopyOfRange(publicKey, parameters.OwfInputSize, publicKey.Length);
	}
}
