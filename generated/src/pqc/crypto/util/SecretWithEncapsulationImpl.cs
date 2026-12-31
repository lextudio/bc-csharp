namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;

public partial class SecretWithEncapsulationImpl : ISecretWithEncapsulation {
	private readonly AtomicBoolean hasBeenDestroyed = new AtomicBoolean(false);

	private readonly byte[] sessionKey;

	private readonly byte[] cipher_text;

	public SecretWithEncapsulationImpl(byte[] sessionKey, byte[] cipher_text) {
		this.sessionKey = sessionKey;
		this.cipher_text = cipher_text;
	}

	public virtual byte[] Secret {
		get {
			byte[] clone = Arrays.Clone(sessionKey);
			CheckDestroyed();
			return clone;
		}
	}

	public virtual byte[] Encapsulation {
		get {
			byte[] clone = Arrays.Clone(cipher_text);
			CheckDestroyed();
			return clone;
		}
	}

	public virtual void Destroy() {
		if (!hasBeenDestroyed.GetAndSet(true)) {
			Arrays.Clear(sessionKey);
			Arrays.Clear(cipher_text);
		}
	}

	public virtual bool IsDestroyed() {
		return hasBeenDestroyed.Get();
	}

	internal virtual void CheckDestroyed() {
		if (IsDestroyed()) {
			throw new System.InvalidOperationException("data has been destroyed");
		}
	}
}
