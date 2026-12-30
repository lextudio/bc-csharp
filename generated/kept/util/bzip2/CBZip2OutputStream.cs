/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

/*
 * This package is based on the work done by Keiron Liddle, Aftex Software
 * <keiron@aftexsw.com> to whom the Ant project is very grateful for his
 * great code.
 */

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Utilities.Bzip2
{
    partial class CBZip2OutputStream
    {

        internal static readonly ushort[] RNums = {
            619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949, 214, 733,
            859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811,
            169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379, 684,
            877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695,
            249, 445, 515, 909, 545, 703, 919, 874, 474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513,
            495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911,
            276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469,
            68, 770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618,
            276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934, 970, 447, 318,
            353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820, 908, 609, 772, 154, 274, 580, 184, 79,
            626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128,
            250, 170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669,
            112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988,
            739, 511, 655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
            926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656, 610, 738, 392,
            760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56,
            204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693, 342, 606,
            134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206,
            73, 263, 980, 736, 876, 478, 430, 305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750,
            807, 827, 150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462,
            293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286, 215, 979,
            792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
            780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265, 203, 50, 668, 108, 645, 990,
            626, 197, 510, 357, 358, 850, 858, 364, 936, 638 };

        /*
         * Knuth's increments seem to work better than Incerpi-Sedgewick here, possibly because the number of elements
         * to sort is usually small, typically <= 20.
         */
        private static readonly int[] Incs = { 1, 4, 13, 40, 121, 364, 1093, 3280, 9841, 29524, 88573, 265720, 797161,
            2391484 };

        /// <summary>Dispose of this stream without disposing of the underlying stream.</summary>
        /// <param name="disposing">true when called from <c>Dispose</c>, false when called from a finalizer.</param>
        protected void Detach(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeOutput: false);
            }
            base.Dispose(disposing);
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                ImplDisposing(disposeOutput: true);
            }
            base.Dispose(disposing);
        }

        private void ImplDisposing(bool disposeOutput)
        {
            if (!closed)
            {
                Finish();
                closed = true;
                if (disposeOutput)
                {
                    this.bsStream.Dispose();
                }
            }
        }

        private void SendMtfValues()
        {

            int v, t, i, j, bt, bc, iter;

            int alphaSize = nInUse + 2;

            /* Decide how many coding tables to use */
            if (nMTF <= 0)
                throw new InvalidOperationException();

            int nGroups;
            if (nMTF < 200)
            {
                nGroups = 2;
            }
            else if (nMTF < 600)
            {
                nGroups = 3;
            }
            else if (nMTF < 1200)
            {
                nGroups = 4;
            }
            else if (nMTF < 2400)
            {
                nGroups = 5;
            }
            else
            {
                nGroups = 6;
            }

            byte[][] len = CreateByteArray(nGroups, alphaSize);
            for (t = 0; t < nGroups; t++)
            {
                Arrays.Fill(len[t], GREATER_ICOST);
            }

            /* Generate an initial set of coding tables */
            {
                int nPart = nGroups;
                int remF = nMTF;
                int ge = -1;
                while (nPart > 0)
                {
                    int gs = ge + 1;
                    int aFreq = 0, tFreq = remF / nPart;
                    while (aFreq < tFreq && ge < alphaSize - 1)
                    {
                        aFreq += mtfFreq[++ge];
                    }

                    if (ge > gs && nPart != nGroups && nPart != 1
                        && ((nGroups - nPart) % 2 == 1))
                    {
                        aFreq -= mtfFreq[ge--];
                    }

                    byte[] len_np = len[nPart - 1];
                    for (v = 0; v < alphaSize; v++)
                    {
                        if (v >= gs && v <= ge)
                        {
                            len_np[v] = LESSER_ICOST;
                        }
                        else
                        {
                            len_np[v] = GREATER_ICOST;
                        }
                    }

                    nPart--;
                    remF -= aFreq;
                }
            }

            int[][] rfreq = CBZip2InputStream.CreateIntArray(BZip2Constants.N_GROUPS, BZip2Constants.MAX_ALPHA_SIZE);
            int[] fave = new int[BZip2Constants.N_GROUPS];
            short[] cost = new short[BZip2Constants.N_GROUPS];

            // Iterate up to N_ITERS times to improve the tables.
            int nSelectors = 0;
            for (iter = 0; iter < BZip2Constants.N_ITERS; iter++)
            {
                for (t = 0; t < nGroups; t++)
                {
                    fave[t] = 0;

                    int[] rfreq_t = rfreq[t];
                    for (v = 0; v < alphaSize; v++)
                    {
                        rfreq_t[v] = 0;
                    }
                }

                nSelectors = 0;
                int gs = 0;
                while (gs < nMTF)
                {
                    /* Set group start & end marks. */

                    /*
                     * Calculate the cost of this group as coded by each of the coding tables.
                     */

                    int ge = System.Math.Min(gs + BZip2Constants.G_SIZE - 1, nMTF - 1);

                    if (nGroups == 6)
                    {
                        byte[] len_0 = len[0], len_1 = len[1], len_2 = len[2], len_3 = len[3], len_4 = len[4], len_5 = len[5];
                        short cost0 = 0, cost1 = 0, cost2 = 0, cost3 = 0, cost4 = 0, cost5 = 0;

                        for (i = gs; i <= ge; i++)
                        {
                            int icv = szptr[i];
                            cost0 += len_0[icv];
                            cost1 += len_1[icv];
                            cost2 += len_2[icv];
                            cost3 += len_3[icv];
                            cost4 += len_4[icv];
                            cost5 += len_5[icv];
                        }

                        cost[0] = cost0;
                        cost[1] = cost1;
                        cost[2] = cost2;
                        cost[3] = cost3;
                        cost[4] = cost4;
                        cost[5] = cost5;
                    }
                    else
                    {
                        for (t = 0; t < nGroups; t++)
                        {
                            cost[t] = 0;
                        }

                        for (i = gs; i <= ge; i++)
                        {
                            int icv = szptr[i];
                            for (t = 0; t < nGroups; t++)
                            {
                                cost[t] += len[t][icv];
                            }
                        }
                    }

                    /*
                    Find the coding table which is best for this group,
                    and record its identity in the selector table.
                    */
                    bc = cost[0];
                    bt = 0;
                    for (t = 1; t < nGroups; t++)
                    {
                        short cost_t = cost[t];
                        if (cost_t < bc)
                        {
                            bc = cost_t;
                            bt = t;
                        }
                    }
                    fave[bt]++;
                    selectors[nSelectors] = (byte)bt;
                    nSelectors++;

                    /*
                    Increment the symbol frequencies for the selected table.
                    */
                    int[] rfreq_bt = rfreq[bt];
                    for (i = gs; i <= ge; i++)
                    {
                        rfreq_bt[szptr[i]]++;
                    }

                    gs = ge + 1;
                }

                /*
                Recompute the tables based on the accumulated frequencies.
                */
                for (t = 0; t < nGroups; t++)
                {
                    HbMakeCodeLengths(len[t], rfreq[t], alphaSize, BZip2Constants.MAX_CODE_LEN_GEN);
                }
            }

            if (nGroups >= 8 || nGroups > BZip2Constants.N_GROUPS)
                throw new InvalidOperationException();
            if (nSelectors >= 32768 || nSelectors > BZip2Constants.MAX_SELECTORS)
                throw new InvalidOperationException();

            int[][] code = CBZip2InputStream.CreateIntArray(BZip2Constants.N_GROUPS, BZip2Constants.MAX_ALPHA_SIZE);

            /* Assign actual codes for the tables. */
            for (t = 0; t < nGroups; t++)
            {
                int maxLen = 0, minLen = 32;
                byte[] len_t = len[t];
                for (i = 0; i < alphaSize; i++)
                {
                    int lti = len_t[i];
                    maxLen = System.Math.Max(maxLen, lti);
                    minLen = System.Math.Min(minLen, lti);
                }
                if (minLen < 1 | maxLen > BZip2Constants.MAX_CODE_LEN_GEN)
                    throw new InvalidOperationException();

                HbAssignCodes(code[t], len_t, minLen, maxLen, alphaSize);
            }

            /* Transmit the mapping table. */
            {
                bool[] inUse16 = new bool[16];
                for (i = 0; i < 16; i++)
                {
                    inUse16[i] = false;
                    int i16 = i * 16;
                    for (j = 0; j < 16; j++)
                    {
                        if (inUse[i16 + j])
                        {
                            inUse16[i] = true;
                            break;
                        }
                    }
                }

                for (i = 0; i < 16; i++)
                {
                    BsPutBit(inUse16[i] ? 1 : 0);
                }

                for (i = 0; i < 16; i++)
                {
                    if (inUse16[i])
                    {
                        int i16 = i * 16;
                        for (j = 0; j < 16; j++)
                        {
                            BsPutBit(inUse[i16 + j] ? 1 : 0);
                        }
                    }
                }
            }

            /* Now the selectors. */
            BsPutBitsSmall(3, nGroups);
            BsPutBits(15, nSelectors);
            {
                int mtfSelectors = 0x00654321;

                for (i = 0; i < nSelectors; i++)
                {
                    // Compute MTF value for the selector.
                    int ll_i = selectors[i];
                    int bitPos = ll_i << 2;
                    int mtfSelector = (mtfSelectors >> bitPos) & 0xF;

                    if (mtfSelector != 1)
                    {
                        int mtfIncMask = (0x00888888 - mtfSelectors + 0x00111111 * mtfSelector) & 0x00888888;
                        mtfSelectors = mtfSelectors - (mtfSelector << bitPos) + (mtfIncMask >> 3);
                    }

                    BsPutBitsSmall(mtfSelector, (1 << mtfSelector) - 2);
                }
            }

            /* Now the coding tables. */
            for (t = 0; t < nGroups; t++)
            {
                byte[] len_t = len[t];
                int curr = len_t[0];
                BsPutBitsSmall(6, curr << 1);
                for (i = 1; i < alphaSize; i++)
                {
                    int lti = len_t[i];
                    while (curr < lti)
                    {
                        BsPutBitsSmall(2, 2);
                        curr++; /* 10 */
                    }
                    while (curr > lti)
                    {
                        BsPutBitsSmall(2, 3);
                        curr--; /* 11 */
                    }
                    BsPutBit(0);
                }
            }

            /* And finally, the block data proper */
            {
                int selCtr = 0;
                int gs = 0;
                while (gs < nMTF)
                {
                    int ge = System.Math.Min(gs + BZip2Constants.G_SIZE - 1, nMTF - 1);

                    int selector_selCtr = selectors[selCtr];
                    byte[] len_selCtr = len[selector_selCtr];
                    int[] code_selCtr = code[selector_selCtr];

                    for (i = gs; i <= ge; i++)
                    {
                        int sfmap_i = szptr[i];
                        BsPutBits(len_selCtr[sfmap_i], code_selCtr[sfmap_i]);
                    }

                    gs = ge + 1;
                    selCtr++;
                }
                if (selCtr != nSelectors)
                    throw new InvalidOperationException();
            }
        }

        private static void PushStackElem(IList<StackElem> stack, int stackCount, int ll, int hh, int dd)
        {
            StackElem stackElem;
            if (stackCount < stack.Count)
            {
                stackElem = stack[stackCount];
            }
            else
            {
                stackElem = new StackElem();
                stack.Add(stackElem);
            }

            stackElem.ll = ll;
            stackElem.hh = hh;
            stackElem.dd = dd;
        }

        private void GenerateMtfValues()
        {
            int i;

            nInUse = 0;

            byte[] yy = new byte[256];
            for (i = 0; i < 256; i++)
            {
                if (inUse[i])
                {
                    yy[nInUse++] = (byte)i;
                }
            }

            int EOB = nInUse + 1;

            for (i = 0; i <= EOB; i++)
            {
                mtfFreq[i] = 0;
            }

            int wr = 0, zPend = 0;
            for (i = 0; i < count; i++)
            {
                byte blockByte = blockBytes[zptr[i]];

                byte tmp = yy[0];
                if (blockByte == tmp)
                {
                    zPend++;
                    continue;
                }

                int sym = 1;
                do
                {
                    byte tmp2 = tmp;
                    tmp = yy[sym];
                    yy[sym++] = tmp2;
                }
                while (blockByte != tmp);
                yy[0] = tmp;

                while (zPend > 0)
                {
                    // RUNA or RUNB
                    int run = --zPend & 1;
                    szptr[wr++] = run;
                    mtfFreq[run]++;
                    zPend >>= 1;
                }

                szptr[wr++] = sym;
                mtfFreq[sym]++;
            }

            while (zPend > 0)
            {
                // RUNA or RUNB
                int run = --zPend & 1;
                szptr[wr++] = run;
                mtfFreq[run]++;
                zPend >>= 1;
            }

            szptr[wr++] = EOB;
            mtfFreq[EOB]++;

            nMTF = wr;
        }

        internal static byte[][] CreateByteArray(int n1, int n2)
        {
            byte[][] a = new byte[n1][];
            for (int k = 0; k < n1; ++k)
            {
                a[k] = new byte[n2];
            }
            return a;
        }
    }

    /// <summary>
    /// A <see cref="CBZip2OutputStream"/> that leaves the underlying stream open when it is disposed.
    /// </summary>
    public class CBZip2OutputStreamLeaveOpen
        : CBZip2OutputStream
    {
        /// <summary>Create a new <see cref="CBZip2OutputStreamLeaveOpen"/>.</summary>
        /// <param name="outStream">The output stream.</param>
        public CBZip2OutputStreamLeaveOpen(Stream outStream)
            : base(outStream)
        {
        }

        /// <summary>Create a new <see cref="CBZip2OutputStreamLeaveOpen"/>.</summary>
        /// <param name="outStream">The output stream.</param>
        /// <param name="blockSize">The block size in bytes.</param>
        public CBZip2OutputStreamLeaveOpen(Stream outStream, int blockSize)
            : base(outStream, blockSize)
        {
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            Detach(disposing);
        }
    }
}
