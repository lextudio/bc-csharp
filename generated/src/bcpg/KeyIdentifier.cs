namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

/*
 * Utility class for matching key-ids / fingerprints.
 * A {@link KeyIdentifier} can be created from either a 64-bit key-id, a fingerprint, or both.
 * This class was created to enable a seamless transition from use of key-ids in the API
 * towards identifying keys via fingerprints.
 */
public partial class KeyIdentifier {
	private readonly byte[] fingerprint;

	private readonly long keyId;

	public KeyIdentifier(string hexEncoded) : this(Hex.Decode(hexEncoded)) {
	}

	/*
	 * Create a new {@link KeyIdentifier} based on a keys fingerprint.
	 * For fingerprints matching the format of a v4, v5 or v6 key, the constructor will
	 * try to derive the corresponding key-id from the fingerprint.
	 *
	 * @param fingerprint fingerprint
	 */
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

	/*
	 * Create a {@link KeyIdentifier} based on the given fingerprint and key-id.
	 *
	 * @param fingerprint fingerprint
	 * @param keyId key-id
	 */
	public KeyIdentifier(byte[] fingerprint, long keyId) {
		this.fingerprint = Arrays.Clone(fingerprint);
		this.keyId = keyId;
	}

	/*
	 * Create a {@link KeyIdentifier} based on the given key-id.
	 * {@code fingerprint} will be set to {@code null}.
	 *
	 * @param keyId key-id
	 */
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

	/*
	 * Create a wildcard {@link KeyIdentifier}.
	 */
	private KeyIdentifier() : this(0L) {
	}

	/*
	 * Create a wildcard {@link KeyIdentifier}.
	 *
	 * @return wildcard key identifier
	 */
	public static KeyIdentifier Wildcard() {
		return new KeyIdentifier();
	}

	/*
	 * Return the fingerprint of the {@link KeyIdentifier}.
	 * {@code fingerprint} might be null, if the {@link KeyIdentifier} was created from just a key-id.
	 * If {@link #isWildcard()} returns true, this method returns an empty, but non-null array.
	 *
	 * @return fingerprint
	 */
	public virtual byte[] GetFingerprint() {
		return Arrays.Clone(fingerprint);
	}

	/*
	 * Return the key-id of the {@link KeyIdentifier}.
	 * This might be {@code 0L} if {@link #isWildcard()} returns true, or if an unknown
	 * fingerprint was passed in.
	 *
	 * @return key-id
	 */
	public virtual long GetKeyId() {
		return keyId;
	}

	/*
	 * Returns true, if the {@link KeyIdentifier} specifies a wildcard (matches anything).
	 * This is for example used with anonymous recipient key-ids / fingerprints, where the recipient
	 * needs to try all available keys to decrypt the message.
	 *
	 * @return is wildcard
	 */
	public virtual bool IsWildcard() {
		return keyId == 0L && (fingerprint == null || fingerprint.Length == 0);
	}

	/*
	 * Return true if the KeyIdentifier has a fingerprint corresponding to the passed in one.
	 *
	 * @param fingerprint the fingerprint to match against.
	 * @return true if there's a match, false otherwise.
	 */
	public virtual bool HasFingerprint(byte[] fingerprint) {
		return Arrays.ConstantTimeAreEqual(this.fingerprint, fingerprint);
	}

	/*
	 * Return true, if this {@link KeyIdentifier} matches the given other {@link KeyIdentifier}.
	 * This will return true if the fingerprint matches, or if the key-id matches,
	 * or if {@link #isWildcard()} returns true.
	 *
	 * @param other the identifier we are matching against.
	 * @return true if we match other, false otherwise.
	 */
	public virtual bool Matches(KeyIdentifier other) {
		if (IsWildcard() || other.IsWildcard()) {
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
			if (!@explicit && candidate.IsWildcard()) {
				return true;
			}
			if (candidate.GetFingerprint() != null && Arrays.ConstantTimeAreEqual(candidate.GetFingerprint(), identifier.GetFingerprint())) {
				return true;
			}
			if (candidate.GetKeyId() == identifier.GetKeyId()) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Return true, if this {@link KeyIdentifier} is present in the given list of {@link KeyIdentifier} .
	 * This will return true if a fingerprint matches, or if a key-id matches,
	 * or if {@link #isWildcard()} returns true.
	 *
	 * @param others the list of key identifiers to check.
	 * @return true, if the identifier is present in the list, false otherwise.
	 */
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
		if (GetFingerprint() != null && other.GetFingerprint() != null) {
			return Arrays.ConstantTimeAreEqual(GetFingerprint(), other.GetFingerprint());
		}
		return GetKeyId() == other.GetKeyId();
	}

	public override int GetHashCode() {
		return (int)GetKeyId();
	}

	public override string ToString() {
		if (IsWildcard()) {
			return "*";
		}
		if (fingerprint == null) {
			return "" + keyId;
		}
		// -DM Hex.toHexString
		return Hex.ToHexString(fingerprint).ToUpperCase(Locale.GetDefault());
	}

	public virtual string ToPrettyPrint() {
		if (IsWildcard()) {
			return "*";
		}
		if (fingerprint == null) {
			return "0x" + Long.ToHexString(keyId).ToUpperCase(Locale.GetDefault());
		}
		return FingerprintUtilities.PrettifyFingerprint(fingerprint);
	}
}
