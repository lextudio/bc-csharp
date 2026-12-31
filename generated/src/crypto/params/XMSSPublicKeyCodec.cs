namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XmssEngine = Org.BouncyCastle.Crypto.Signers.Xmss.XmssEngine;

/// <summary>The wire form an XMSS and an XMSS^MT public key share.</summary>
/// <remarks>
/// <para>
/// RFC 8391 sec. 4.1.7 and sec. 4.2.5 give the two the same shape - root followed by SEED, both n
/// bytes - and NIST SP 800-208 sec. 5 puts a four byte parameter set identifier in front of each,
/// so the encoding differs between the families only in which parameter set the identifier names.
/// The two key classes carried a line for line copy of it each, and had to be hand edited in
/// lockstep whenever it changed; this is the one copy. It stays package private: the classes it
/// serves are the public surface, and the name starts XMSS so that the <c>crypto/params/XMSS*</c>
/// excludes the jdk1.4 and jdk1.3 Ant builds already carry keep covering it.
/// </para><para>
/// <c>resolve</c> is the same argument one level up. A key is built either from an encoding or
/// from the fields themselves, and which of the two it was decides where its parameter set
/// identifier comes from and whether the root and the seed are checked against n or decoded at it -
/// so a rule about how a public key resolves its three fields is a rule about the encoding, and
/// belonged beside it rather than in two constructors that had it word for word.
/// </para>
/// </remarks>
internal partial class XmssPublicKeyCodec {
	/// <summary>
	/// The width of the SP 800-208 parameter set identifier. Zero is not a registered value, so it
	/// is what a key written before the identifier existed is given, and a key carrying it is
	/// encoded without one.
	/// </summary>
	private const int OID_SIZE = 4;

	private readonly int oid;

	private readonly byte[] root;

	private readonly byte[] publicSeed;

	private XmssPublicKeyCodec(int oid, byte[] root, byte[] publicSeed) {
		this.oid = oid;
		this.root = root;
		this.publicSeed = publicSeed;
	}

	/// <summary>
	/// Read a public key encoding, in either the current form or the pre-RFC one that carries no
	/// parameter set identifier. Which one it is is decided by the length, so the length is checked
	/// before anything is read out of it.
	/// </summary>
	/// <param name="publicKey">the encoding.</param>
	/// <param name="n">the security parameter of the key's parameter set, in bytes.</param>
	internal static XmssPublicKeyCodec Decode(byte[] publicKey, int n) {
		if (publicKey.Length == n + n) {
			// pre-rfc final key without OID.
			return new XmssPublicKeyCodec(0, Arrays.CopyOfRange(publicKey, 0, n), Arrays.CopyOfRange(publicKey, n, n + n));
		}
		if (publicKey.Length == OID_SIZE + n + n) {
			return new XmssPublicKeyCodec(Pack.BigEndianToInt(publicKey, 0), Arrays.CopyOfRange(publicKey, OID_SIZE, OID_SIZE + n), Arrays.CopyOfRange(publicKey, OID_SIZE + n, OID_SIZE + n + n));
		}
		throw new System.ArgumentException("public key has wrong size");
	}

	/// <summary>The three fields of a public key, from whichever of the two ways its builder was given them.</summary>
	/// <param name="publicKey">an encoding to take apart, or null when the fields were set directly.</param>
	/// <param name="n">the security parameter of the key's parameter set, in bytes.</param>
	/// <param name="parameterSetOID">
	/// the identifier the key's own parameter set carries, which is what a
	///                        key built from fields records; a decoded key keeps the one its
	///                        encoding named, including the zero of a key written before the
	///                        identifier existed.
	/// </param>
	/// <param name="root">the root, or null to be allocated at n.</param>
	/// <param name="publicSeed">the seed, or null to be allocated at n.</param>
	internal static XmssPublicKeyCodec Resolve(byte[] publicKey, int n, int parameterSetOID, byte[] root, byte[] publicSeed) {
		if (publicKey != null) {
			/* import */
			return Decode(publicKey, n);
		}
		/* set */
		return new XmssPublicKeyCodec(parameterSetOID, XmssEngine.ValidateOrAllocate(root, n, "root"), XmssEngine.ValidateOrAllocate(publicSeed, n, "publicSeed"));
	}

	/// <summary>
	/// The encoding of a key holding these fields: oid || root || seed, with the oid omitted when
	/// it is zero.
	/// </summary>
	/// <remarks>
	/// The sizes come from the arrays themselves rather than from the parameter set, which is where
	/// the two copies took them from while copying by array length - the same number by
	/// construction, since both fields are pinned to n before a key can hold them, but two ways of
	/// saying it that nothing kept in step.
	/// </remarks>
	internal static byte[] Encode(int oid, byte[] root, byte[] publicSeed) {
		/* oid || root || seed */
		int oidSize = (oid != 0) ? OID_SIZE : 0;
		byte[] @out = new byte[oidSize + root.Length + publicSeed.Length];
		int position = 0;
		/* copy oid */
		if (oid != 0) {
			Pack.IntToBigEndian(oid, @out, position);
			position += OID_SIZE;
		}
		/* copy root */
		JavaSystem.Arraycopy(root, 0, @out, position, root.Length);
		position += root.Length;
		/* copy public seed */
		JavaSystem.Arraycopy(publicSeed, 0, @out, position, publicSeed.Length);
		return @out;
	}

	internal virtual int GetOid() {
		return oid;
	}

	internal virtual byte[] GetRoot() {
		return root;
	}

	internal virtual byte[] GetPublicSeed() {
		return publicSeed;
	}
}
