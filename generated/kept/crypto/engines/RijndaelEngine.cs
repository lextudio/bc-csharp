using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RijndaelEngine
    {

        private static readonly byte[] Logtable =
        {
            0,    0,    25,   1,    50,   2,    26,   198,
            75,   199,  27,   104,  51,   238,  223,  3,
            100,  4,    224,  14,   52,   141,  129,  239,
            76,   113,  8,    200,  248,  105,  28,   193,
            125,  194,  29,   181,  249,  185,  39,   106,
            77,   228,  166,  114,  154,  201,  9,    120,
            101,  47,   138,  5,    33,   15,   225,  36,
            18,   240,  130,  69,   53,   147,  218,  142,
            150,  143,  219,  189,  54,   208,  206,  148,
            19,   92,   210,  241,  64,   70,   131,  56,
            102,  221,  253,  48,   191,  6,    139,  98,
            179,  37,   226,  152,  34,   136,  145,  16,
            126,  110,  72,   195,  163,  182,  30,   66,
            58,   107,  40,   84,   250,  133,  61,   186,
            43,   121,  10,   21,   155,  159,  94,   202,
            78,   212,  172,  229,  243,  115,  167,  87,
            175,  88,   168,  80,   244,  234,  214,  116,
            79,   174,  233,  213,  231,  230,  173,  232,
            44,   215,  117,  122,  235,  22,   11,   245,
            89,   203,  95,   176,  156,  169,  81,   160,
            127,  12,   246,  111,  23,   196,  73,   236,
            216,  67,   31,   45,   164,  118,  123,  183,
            204,  187,  62,   90,   251,  96,   177,  134,
            59,   82,   161,  108,  170,  85,   41,   157,
            151,  178,  135,  144,  97,   190,  220,  252,
            188,  149,  207,  205,  55,   63,   91,   209,
            83,   57,   132,  60,   65,   162,  109,  71,
            20,   42,   158,  93,   86,   242,  211,  171,
            68,   17,   146,  217,  35,   32,   46,   137,
            180,  124,  184,  38,   119,  153,  227,  165,
            103,  74,   237,  222,  197,  49,   254,  24,
            13,   99,   140,  128,  192,  247,  112,  7
        };

        private static readonly byte[] Alogtable =
        {
            0,   3,   5,  15,  17,  51,  85, 255,  26,  46, 114, 150, 161, 248,  19,  53,
            95, 225,  56,  72, 216, 115, 149, 164, 247,   2,   6,  10,  30,  34, 102, 170,
            229,  52,  92, 228,  55,  89, 235,  38, 106, 190, 217, 112, 144, 171, 230,  49,
            83, 245,   4,  12,  20,  60,  68, 204,  79, 209, 104, 184, 211, 110, 178, 205,
            76, 212, 103, 169, 224,  59,  77, 215,  98, 166, 241,   8,  24,  40, 120, 136,
            131, 158, 185, 208, 107, 189, 220, 127, 129, 152, 179, 206,  73, 219, 118, 154,
            181, 196,  87, 249,  16,  48,  80, 240,  11,  29,  39, 105, 187, 214,  97, 163,
            254,  25,  43, 125, 135, 146, 173, 236,  47, 113, 147, 174, 233,  32,  96, 160,
            251,  22,  58,  78, 210, 109, 183, 194,  93, 231,  50,  86, 250,  21,  63,  65,
            195,  94, 226,  61,  71, 201,  64, 192,  91, 237,  44, 116, 156, 191, 218, 117,
            159, 186, 213, 100, 172, 239,  42, 126, 130, 157, 188, 223, 122, 142, 137, 128,
            155, 182, 193,  88, 232,  35, 101, 175, 234,  37, 111, 177, 200,  67, 197,  84,
            252,  31,  33,  99, 165, 244,   7,   9,  27,  45, 119, 153, 176, 203,  70, 202,
            69, 207,  74, 222, 121, 139, 134, 145, 168, 227,  62,  66, 198,  81, 243,  14,
            18,  54,  90, 238,  41, 123, 141, 140, 143, 138, 133, 148, 167, 242,  13,  23,
            57,  75, 221, 124, 132, 151, 162, 253,  28,  36, 108, 180, 199,  82, 246,   1,
            3,   5,  15,  17,  51,  85, 255,  26,  46, 114, 150, 161, 248,  19,  53,
            95, 225,  56,  72, 216, 115, 149, 164, 247,   2,   6,  10,  30,  34, 102, 170,
            229,  52,  92, 228,  55,  89, 235,  38, 106, 190, 217, 112, 144, 171, 230,  49,
            83, 245,   4,  12,  20,  60,  68, 204,  79, 209, 104, 184, 211, 110, 178, 205,
            76, 212, 103, 169, 224,  59,  77, 215,  98, 166, 241,   8,  24,  40, 120, 136,
            131, 158, 185, 208, 107, 189, 220, 127, 129, 152, 179, 206,  73, 219, 118, 154,
            181, 196,  87, 249,  16,  48,  80, 240,  11,  29,  39, 105, 187, 214,  97, 163,
            254,  25,  43, 125, 135, 146, 173, 236,  47, 113, 147, 174, 233,  32,  96, 160,
            251,  22,  58,  78, 210, 109, 183, 194,  93, 231,  50,  86, 250,  21,  63,  65,
            195,  94, 226,  61,  71, 201,  64, 192,  91, 237,  44, 116, 156, 191, 218, 117,
            159, 186, 213, 100, 172, 239,  42, 126, 130, 157, 188, 223, 122, 142, 137, 128,
            155, 182, 193,  88, 232,  35, 101, 175, 234,  37, 111, 177, 200,  67, 197,  84,
            252,  31,  33,  99, 165, 244,   7,   9,  27,  45, 119, 153, 176, 203,  70, 202,
            69, 207,  74, 222, 121, 139, 134, 145, 168, 227,  62,  66, 198,  81, 243,  14,
            18,  54,  90, 238,  41, 123, 141, 140, 143, 138, 133, 148, 167, 242,  13,  23,
            57,  75, 221, 124, 132, 151, 162, 253,  28,  36, 108, 180, 199,  82, 246,   1,
        };

        /**
        * Calculate the necessary round keys
        * The number of calculations depends on keyBits and blockBits
        */
        private long[][] GenerateWorkingKey(KeyParameter keyParameter)
        {
            var key = keyParameter.InternalKey;

            int KC;
            int         t, rconpointer = 0;
            int         keyBits = key.Length * 8;
            byte[,]    tk = new byte[4,MAXKC];
            //long[,]    W = new long[MAXROUNDS+1,4];
            long[][]    W = new long[MAXROUNDS+1][];

            for (int i = 0; i < MAXROUNDS+1; i++) W[i] = new long[4];

            switch (keyBits)
            {
                case 128:
                    KC = 4;
                    break;
                case 160:
                    KC = 5;
                    break;
                case 192:
                    KC = 6;
                    break;
                case 224:
                    KC = 7;
                    break;
                case 256:
                    KC = 8;
                    break;
                default :
                    throw new ArgumentException("Key length not 128/160/192/224/256 bits.");
            }

            if (keyBits >= blockBits)
            {
                ROUNDS = KC + 6;
            }
            else
            {
                ROUNDS = (BC / 8) + 6;
            }

            //
            // copy the key into the processing area
            //
            int index = 0;

            for (int i = 0; i < key.Length; i++)
            {
                tk[i % 4,i / 4] = key[index++];
            }

            t = 0;

            //
            // copy values into round key array
            //
            for (int j = 0; (j < KC) && (t < (ROUNDS+1)*(BC / 8)); j++, t++)
            {
                for (int i = 0; i < 4; i++)
                {
                    W[t / (BC / 8)][i] |= (long)(tk[i,j] & 0xff) << ((t * 8) % BC);
                }
            }

            //
            // while not enough round key material calculated
            // calculate new values
            //
            while (t < (ROUNDS+1)*(BC/8))
            {
                for (int i = 0; i < 4; i++)
                {
                    tk[i,0] ^= S[tk[(i+1)%4,KC-1] & 0xff];
                }
                tk[0,0] ^= (byte) rcon[rconpointer++];

                if (KC <= 6)
                {
                    for (int j = 1; j < KC; j++)
                    {
                        for (int i = 0; i < 4; i++)
                        {
                            tk[i,j] ^= tk[i,j-1];
                        }
                    }
                }
                else
                {
                    for (int j = 1; j < 4; j++)
                    {
                        for (int i = 0; i < 4; i++)
                        {
                            tk[i,j] ^= tk[i,j-1];
                        }
                    }
                    for (int i = 0; i < 4; i++)
                    {
                        tk[i,4] ^= S[tk[i,3] & 0xff];
                    }
                    for (int j = 5; j < KC; j++)
                    {
                        for (int i = 0; i < 4; i++)
                        {
                            tk[i,j] ^= tk[i,j-1];
                        }
                    }
                }

                //
                // copy values into round key array
                //
                for (int j = 0; (j < KC) && (t < (ROUNDS+1)*(BC/8)); j++, t++)
                {
                    for (int i = 0; i < 4; i++)
                    {
                        W[t / (BC/8)][i] |= (long)(tk[i,j] & 0xff) << ((t * 8) % (BC));
                    }
                }
            }
            return W;
        }

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (workingKey == null)
                throw new InvalidOperationException("Rijndael engine not initialised");

            Check.DataLength(input, (BC / 2), "input buffer too short");
            Check.OutputLength(output, (BC / 2), "output buffer too short");

            UnPackBlock(input);

            if (forEncryption)
            {
                EncryptBlock(workingKey);
            }
            else
            {
                DecryptBlock(workingKey);
            }

            PackBlock(output);

            return BC / 2;
        }

        private void UnPackBlock(ReadOnlySpan<byte> input)
        {
            int index = 0;

            A0 = (long)(input[index++] & 0xff);
            A1 = (long)(input[index++] & 0xff);
            A2 = (long)(input[index++] & 0xff);
            A3 = (long)(input[index++] & 0xff);

            for (int j = 8; j != BC; j += 8)
            {
                A0 |= (long)(input[index++] & 0xff) << j;
                A1 |= (long)(input[index++] & 0xff) << j;
                A2 |= (long)(input[index++] & 0xff) << j;
                A3 |= (long)(input[index++] & 0xff) << j;
            }
        }

        private void PackBlock(Span<byte> output)
        {
            int index = 0;

            for (int j = 0; j != BC; j += 8)
            {
                output[index++] = (byte)(A0 >> j);
                output[index++] = (byte)(A1 >> j);
                output[index++] = (byte)(A2 >> j);
                output[index++] = (byte)(A3 >> j);
            }
        }
    }
}
