using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class IsoTrailers
    {

        private static IDictionary<string, int> CreateTrailerMap()
        {
            var trailers = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            trailers.Add("RIPEMD128", TRAILER_RIPEMD128);
            trailers.Add("RIPEMD160", TRAILER_RIPEMD160);

            trailers.Add("SHA-1", TRAILER_SHA1);
            trailers.Add("SHA-224", TRAILER_SHA224);
            trailers.Add("SHA-256", TRAILER_SHA256);
            trailers.Add("SHA-384", TRAILER_SHA384);
            trailers.Add("SHA-512", TRAILER_SHA512);
            trailers.Add("SHA-512/224", TRAILER_SHA512_224);
            trailers.Add("SHA-512/256", TRAILER_SHA512_256);

            trailers.Add("Whirlpool", TRAILER_WHIRLPOOL);

            return trailers;
        }

        // IDictionary is (string -> Int32)
        private static readonly IDictionary<string, int> TrailerMap = CreateTrailerMap();
    }
}
