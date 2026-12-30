using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class SM3Digest
    {

        /*

    3.4.2.  Constants


       Tj = 79cc4519        when 0  < = j < = 15
       Tj = 7a879d8a        when 16 < = j < = 63

    3.4.3.  Boolean function


       FFj(X;Y;Z) = X XOR Y XOR Z                       when 0  < = j < = 15
                  = (X AND Y) OR (X AND Z) OR (Y AND Z) when 16 < = j < = 63

       GGj(X;Y;Z) = X XOR Y XOR Z                       when 0  < = j < = 15
                  = (X AND Y) OR (NOT X AND Z)          when 16 < = j < = 63

       The X, Y, Z in the fomular are words!GBP

    3.4.4.  Permutation function


       P0(X) = X XOR (X <<<  9) XOR (X <<< 17)   ## ROLL, not SHIFT
       P1(X) = X XOR (X <<< 15) XOR (X <<< 23)   ## ROLL, not SHIFT

       The X in the fomular are a word.

    ----------

    Each ROLL converted to Java expression:

    ROLL 9  :  ((x <<  9) | (x >> (32-9))))
    ROLL 17 :  ((x << 17) | (x >> (32-17)))
    ROLL 15 :  ((x << 15) | (x >> (32-15)))
    ROLL 23 :  ((x << 23) | (x >> (32-23)))

     */

        private uint P0(uint x)
        {
            uint r9 = ((x << 9) | (x >> (32 - 9)));
            uint r17 = ((x << 17) | (x >> (32 - 17)));
            return (x ^ r9 ^ r17);
        }

        private uint P1(uint x)
        {
            uint r15 = ((x << 15) | (x >> (32 - 15)));
            uint r23 = ((x << 23) | (x >> (32 - 23)));
            return (x ^ r15 ^ r23);
        }

        private uint FF0(uint x, uint y, uint z)
        {
            return (x ^ y ^ z);
        }

        private uint FF1(uint x, uint y, uint z)
        {
            return ((x & y) | (x & z) | (y & z));
        }

        private uint GG0(uint x, uint y, uint z)
        {
            return (x ^ y ^ z);
        }

        private uint GG1(uint x, uint y, uint z)
        {
            return ((x & y) | ((~x) & z));
        }
    }
}
