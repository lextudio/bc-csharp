namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

/// <summary>
/// Utility class for matching key-ids / fingerprints.
/// A <see cref="KeyIdentifier"/> can be created from either a 64-bit key-id, a fingerprint, or both.
/// This class was created to enable a seamless transition from use of key-ids in the API
/// towards identifying keys via fingerprints.
/// </summary>
public partial class KeyIdentifier {
	private readonly byte[] fingerprint;

	private readonly long keyId;

	public KeyIdentifier(string hexEncoded) : this(Hex.Decode(hexEncoded)) {
	}

	/// <summary>
	/// Create a new <see cref="KeyIdentifier"/> based on a keys fingerprint.
	/// For fingerprints matching the format of a v4, v5 or v6 key, the constructor will
	/// try to derive the corresponding key-id from the fingerprint.
	/// </summary>
	/// <param name="fingerprint">fingerprint</param>
	public KeyIdentifier(byte[] fingerprint) {
		// Long KeyID
		if (fingerprint.Length == 8) {
			keyId = FingerprintUtilities.LongFromRightMostBytes(fingerprint);
			this.fingerprint = null;
			return;
		}
		this.fingerprint = Arrays.Clone(fingerprint);
		// v4
		if (fingerprint.Length == 20) {
			keyId = FingerprintUtilities.KeyIDFromV4Fingerprint(fingerprint);
		}
		else if (fingerprint.Length == 32) {
			keyId = FingerprintUtilities.KeyIDFromV6Fingerprint(fingerprint);
		}
		else {
			keyId = 0L;
		}
	}

	/// <summary>Create a <see cref="KeyIdentifier"/> based on the given fingerprint and key-id.</summary>
	/// <param name="fingerprint">fingerprint</param>
	/// <param name="keyId">key-id</param>
	public KeyIdentifier(byte[] fingerprint, long keyId) {
		this.fingerprint = Arrays.Clone(fingerprint);
		this.keyId = keyId;
	}

	/// <summary>
	/// Create a <see cref="KeyIdentifier"/> based on the given key-id.
	/// <c>fingerprint</c> will be set to <c>null</c>.
	/// </summary>
	/// <param name="keyId">key-id</param>
	public KeyIdentifier(long keyId) {
		if (keyId == 0L) {
			this.keyId = 0L;
			this.fingerprint = new byte[0];
		}
		else {
			this.keyId = keyId;
			this.fingerprint = null;
		}
	}

	/// <summary>Create a wildcard <see cref="KeyIdentifier"/>.</summary>
	private KeyIdentifier() : this(0L) {
	}

	/// <summary>Create a wildcard <see cref="KeyIdentifier"/>.</summary>
	/// <returns>wildcard key identifier</returns>
	public static KeyIdentifier Wildcard() {
		return new KeyIdentifier();
	}

	/// <summary>
	/// Return the fingerprint of the <see cref="KeyIdentifier"/>.
	/// <c>fingerprint</c> might be null, if the <see cref="KeyIdentifier"/> was created from just a key-id.
	/// If <see cref="KeyIdentifier.IsWildcard"/> returns true, this method returns an empty, but non-null array.
	/// </summary>
	/// <value>fingerprint</value>
	public virtual byte[] Fingerprint {
		get {
			return Arrays.Clone(fingerprint);
		}
	}

	/// <summary>
	/// Return the key-id of the <see cref="KeyIdentifier"/>.
	/// This might be <c>0L</c> if <see cref="KeyIdentifier.IsWildcard"/> returns true, or if an unknown
	/// fingerprint was passed in.
	/// </summary>
	/// <value>key-id</value>
	public virtual long KeyId {
		get {
			return keyId;
		}
	}

	/// <summary>
	/// Returns true, if the <see cref="KeyIdentifier"/> specifies a wildcard (matches anything).
	/// This is for example used with anonymous recipient key-ids / fingerprints, where the recipient
	/// needs to try all available keys to decrypt the message.
	/// </summary>
	/// <value>is wildcard</value>
	public virtual bool IsWildcard {
		get {
			return keyId == 0L && (fingerprint == null || fingerprint.Length == 0);
		}
	}

	/// <summary>Return true if the KeyIdentifier has a fingerprint corresponding to the passed in one.</summary>
	/// <param name="fingerprint">the fingerprint to match against.</param>
	/// <returns>true if there's a match, false otherwise.</returns>
	public virtual bool HasFingerprint(byte[] fingerprint) {
		return Arrays.ConstantTimeAreEqual(this.fingerprint, fingerprint);
	}

	/// <summary>
	/// Return true, if this <see cref="KeyIdentifier"/> matches the given other <see cref="KeyIdentifier"/>.
	/// This will return true if the fingerprint matches, or if the key-id matches,
	/// or if <see cref="KeyIdentifier.IsWildcard"/> returns true.
	/// </summary>
	/// <param name="other">the identifier we are matching against.</param>
	/// <returns>true if we match other, false otherwise.</returns>
	public virtual bool Matches(KeyIdentifier other) {
		if (this.IsWildcard || other.IsWildcard) {
			return true;
		}
		return MatchesExplicit(other);
	}

	public virtual bool MatchesExplicit(KeyIdentifier other) {
		if (fingerprint != null && other.fingerprint != null) {
			return Arrays.ConstantTimeAreEqual(fingerprint, other.fingerprint);
		}
		else {
			return keyId == other.keyId;
		}
	}

	public static bool Matches(List<KeyIdentifier> identifiers, KeyIdentifier identifier, bool @explicit) {
		for (Iterator<object> it = identifiers.Iterator(); it.HasNext(); ) {
			KeyIdentifier candidate = (KeyIdentifier)it.Next();
			if (!@explicit && candidate.IsWildcard) {
				return true;
			}
			if (candidate.Fingerprint != null && Arrays.ConstantTimeAreEqual(candidate.Fingerprint, identifier.Fingerprint)) {
				return true;
			}
			if (candidate.KeyId == identifier.KeyId) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Return true, if this <see cref="KeyIdentifier"/> is present in the given list of <see cref="KeyIdentifier"/> .
	/// This will return true if a fingerprint matches, or if a key-id matches,
	/// or if <see cref="KeyIdentifier.IsWildcard"/> returns true.
	/// </summary>
	/// <param name="others">the list of key identifiers to check.</param>
	/// <returns>true, if the identifier is present in the list, false otherwise.</returns>
	public virtual bool IsPresentIn(List<KeyIdentifier> others) {
		for (Iterator<object> it = others.Iterator(); it.HasNext(); ) {
			if (this.MatchesExplicit((KeyIdentifier)it.Next())) {
				return true;
			}
		}
		return false;
	}

	public override bool Equals(object obj) {
		if (obj == null) {
			return false;
		}
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is KeyIdentifier)) {
			return false;
		}
		KeyIdentifier other = (KeyIdentifier)obj;
		if (Fingerprint != null && other.Fingerprint != null) {
			return Arrays.ConstantTimeAreEqual(Fingerprint, other.Fingerprint);
		}
		return KeyId == other.KeyId;
	}

	public override int GetHashCode() {
		return (int)KeyId;
	}

	public override string ToString() {
		if (this.IsWildcard) {
			return "*";
		}
		if (fingerprint == null) {
			return "" + keyId;
		}
		// -DM Hex.toHexString
		return Hex.ToHexString(fingerprint).ToUpperCase(Locale.GetDefault());
	}

	public virtual string ToPrettyPrint() {
		if (this.IsWildcard) {
			return "*";
		}
		if (fingerprint == null) {
			return "0x" + Long.ToHexString(keyId).ToUpperCase(Locale.GetDefault());
		}
		return FingerprintUtilities.PrettifyFingerprint(fingerprint);
	}
}
