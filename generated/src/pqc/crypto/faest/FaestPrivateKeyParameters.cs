namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// FAEST private key: encoded as <c>owfInput || owfKey</c> (matching the upstream
/// <c>SK_INPUT || SK_KEY</c> layout). Length matches <see cref="FaestParameters.SkSize"/>.
/// </summary>
public partial class FaestPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly FaestParameters parameters;

	private readonly byte[] privateKey;

	public FaestPrivateKeyParameters(FaestParameters parameters, byte[] privateKey) : base(true) {
		if (privateKey.Length != parameters.SkSize) {
			throw new System.ArgumentException("private key length must be " + parameters.SkSize + ", got " + privateKey.Length);
		}
		this.parameters = parameters;
		this.privateKey = Arrays.Clone(privateKey);
	}

	public virtual byte[] PrivateKey {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(privateKey);
		}
	}

	public virtual FaestParameters Parameters {
		get {
			return parameters;
		}
	}

	/// <summary>OWF input (the public OWF argument): first <c>owfInputSize</c> bytes.</summary>
	internal virtual byte[] GetOwfInput() {
		return Arrays.CopyOfRange(privateKey, 0, parameters.OwfInputSize);
	}

	/// <summary>OWF key (the secret OWF argument): remaining <c>lambda/8</c> bytes.</summary>
	internal virtual byte[] GetOwfKey() {
		return Arrays.CopyOfRange(privateKey, parameters.OwfInputSize, privateKey.Length);
	}
}
