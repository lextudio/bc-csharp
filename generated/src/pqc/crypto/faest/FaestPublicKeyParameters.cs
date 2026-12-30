namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/*
 * FAEST public key: encoded as {@code owfInput || owfOutput}.
 * Length matches {@link FaestParameters#getPkSize()}.
 */
public partial class FaestPublicKeyParameters : AsymmetricKeyParameter {
	private readonly FaestParameters parameters;

	private readonly byte[] publicKey;

	public FaestPublicKeyParameters(FaestParameters parameters, byte[] publicKey) : base(false) {
		if (publicKey.Length != parameters.GetPkSize()) {
			throw new System.ArgumentException("public key length must be " + parameters.GetPkSize() + ", got " + publicKey.Length);
		}
		this.parameters = parameters;
		this.publicKey = Arrays.Clone(publicKey);
	}

	public virtual byte[] GetPublicKey() {
		return Arrays.Clone(publicKey);
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(publicKey);
	}

	public virtual FaestParameters GetParameters() {
		return parameters;
	}

	/* OWF input (the public OWF argument): first {@code owfInputSize} bytes. */
	internal virtual byte[] GetOwfInput() {
		return Arrays.CopyOfRange(publicKey, 0, parameters.GetOwfInputSize());
	}

	/* OWF output (the public OWF image): remaining bytes after the input. */
	internal virtual byte[] GetOwfOutput() {
		return Arrays.CopyOfRange(publicKey, parameters.GetOwfInputSize(), publicKey.Length);
	}
}
