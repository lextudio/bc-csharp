namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;

/// <summary>
/// <see cref="PgpObjectFactory"/> that uses the Bouncy Castle lightweight API to implement cryptographic
/// primitives.
/// </summary>
public partial class BcPgpObjectFactory : PgpObjectFactory {
	/// <summary>Construct an object factory to read PGP objects from encoded data.</summary>
	/// <param name="encoded">the PGP encoded data.</param>
	public BcPgpObjectFactory(byte[] encoded) : this(new ByteArrayInputStream(encoded)) {
	}

	/// <summary>Construct an object factory to read PGP objects from a stream.</summary>
	/// <param name="in">the stream containing PGP encoded objects.</param>
	public BcPgpObjectFactory(InputStream @in) : base(@in, new BcKeyFingerprintCalculator()) {
	}
}
