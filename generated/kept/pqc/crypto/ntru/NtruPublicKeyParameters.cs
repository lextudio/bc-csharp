using System;

namespace Org.BouncyCastle.Pqc.Crypto.Ntru
{
    partial class NtruPublicKeyParameters
    {
        /// <summary>Creates an <see cref="NtruPublicKeyParameters"/> from its raw public key encoding.</summary>
        /// <param name="parameters">The NTRU parameter set this key belongs to.</param>
        /// <param name="encoding">
        /// The raw public key bytes; length must equal the parameter set's public key length.
        /// </param>
        /// <returns>A new instance wrapping a defensive copy of <paramref name="encoding"/>.</returns>
        /// <exception cref="ArgumentNullException">
        /// If <paramref name="parameters"/> or <paramref name="encoding"/> is null.
        /// </exception>
        /// <exception cref="ArgumentException">If <paramref name="encoding"/> has the wrong length.</exception>
        public static NtruPublicKeyParameters FromEncoding(NtruParameters parameters, byte[] encoding)
        {
            return new NtruPublicKeyParameters(parameters, encoding);
        }
    }
}
