using System;
using System.IO;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;
namespace Org.BouncyCastle.Crypto.Parameters {
partial class Ed448PrivateKeyParameters {
	public Ed448PrivateKeyParameters(ReadOnlySpan<byte> buf) : this(buf.ToArray()) { }
}
}
