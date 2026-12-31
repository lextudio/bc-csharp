using System;
using System.IO;

using Org.BouncyCastle.Tls.Crypto;

namespace Org.BouncyCastle.Tls
{
    partial interface ITlsPeer
    {

        // TODO[api] Remove this; the DTLS record layer now unconditionally discards invalid records
        /// <summary>Formerly indicated whether a DTLS connection should ignore corrupt records (bad_record_mac)
        /// instead of failing the connection.</summary>
        /// <remarks>This value is no longer consulted. Invalid DTLS records (bad MAC, invalid length, etc.) are
        /// always silently discarded, preserving the association, per RFC 9147 section 4.5.2 and RFC 9146
        /// section 6.</remarks>
        /// <returns>Ignored.</returns>
        [Obsolete("Will be removed")]
        bool IgnoreCorruptDtlsRecords  => throw new System.NotSupportedException();
    }
}
