/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package pdiffcorrelator;

import java.util.*;

import generic.stl.Pair;

import static pdiffcorrelator.PdiffProgramCorrelatorFactory.*;

import ghidra.feature.vt.api.main.*;
import ghidra.feature.vt.api.util.VTAbstractProgramCorrelator;
import ghidra.framework.options.ToolOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * PDiff correlator for Version Tracking. Compares function pairs using
 * per-basic-block mnemonic hashing combined with stack frame size analysis.
 *
 * <p>Produces a combined similarity score:
 * <ul>
 *   <li>95% basic-block mnemonic hash similarity (sorted-merge counting)</li>
 *   <li>5% stack frame size similarity (min/max ratio)</li>
 * </ul>
 *
 * <p>Successor to the Bulk Basic Block Mnemonics Match correlator from
 * <a href="https://github.com/clearbluejar/ghidra-patchdiff-correlator">ghidra-patchdiff-correlator</a>.
 */
public class PdiffProgramCorrelator extends VTAbstractProgramCorrelator {

	private final BasicBlockMnemonicFunctionBulker bulker =
		BasicBlockMnemonicFunctionBulker.INSTANCE;

	public PdiffProgramCorrelator(Program sourceProgram, AddressSetView sourceAddressSet,
			Program destinationProgram, AddressSetView destinationAddressSet,
			ToolOptions options) {
		super(sourceProgram, sourceAddressSet, destinationProgram, destinationAddressSet, options);
	}

	@Override
	public String getName() {
		return PdiffProgramCorrelatorFactory.NAME;
	}

	@Override
	protected void doCorrelate(VTMatchSet matchSet, TaskMonitor monitor)
			throws CancelledException {

		double similarityThreshold =
			getOptions().getDouble(SIMILARITY_THRESHOLD, SIMILARITY_THRESHOLD_DEFAULT);
		double confidenceThreshold =
			getOptions().getDouble(CONFIDENCE_THRESHOLD, CONFIDENCE_THRESHOLD_DEFAULT);
		boolean symbolNamesMustMatch =
			getOptions().getBoolean(SYMBOL_NAMES_MUST_MATCH, SYMBOL_NAMES_MUST_MATCH_DEFAULT);
		boolean ignoreUndefined =
			getOptions().getBoolean(IGNORE_UNDEFINED_SYMBOLS, IGNORE_UNDEFINED_SYMBOLS_DEFAULT);
		boolean onlyMatchAccepted =
			getOptions().getBoolean(ONLY_MATCH_ACCEPTED_MATCHES,
				ONLY_MATCH_ACCEPTED_MATCHES_DEFAULT);

		VTMatchInfo matchInfo = new VTMatchInfo(matchSet);

		Program srcProg = getSourceProgram();
		Program dstProg = getDestinationProgram();

		FunctionIterator srcFuncIter =
			srcProg.getFunctionManager().getFunctions(getSourceAddressSet(), true);
		FunctionIterator dstFuncIter =
			dstProg.getFunctionManager().getFunctions(getDestinationAddressSet(), true);

		monitor.setIndeterminate(false);
		monitor.initialize(srcProg.getFunctionManager().getFunctionCount() +
			dstProg.getFunctionManager().getFunctionCount());
		monitor.setMessage("(1/3) Collecting functions");

		// Build address maps for source and destination functions (skip thunks)
		HashMap<Address, List<Long>> srcHashMap = new HashMap<>();
		HashMap<Address, List<Long>> dstHashMap = new HashMap<>();

		while (!monitor.isCancelled() && srcFuncIter.hasNext()) {
			monitor.incrementProgress(1);
			Function func = srcFuncIter.next();
			if (!func.isThunk()) {
				srcHashMap.put(func.getEntryPoint(), null);
			}
		}

		while (!monitor.isCancelled() && dstFuncIter.hasNext()) {
			monitor.incrementProgress(1);
			Function func = dstFuncIter.next();
			if (!func.isThunk()) {
				dstHashMap.put(func.getEntryPoint(), null);
			}
		}

		// Build the set of function pairs to compare
		HashSet<Pair<Address, Address>> diffSet = new HashSet<>();
		if (onlyMatchAccepted) {
			// Only compare function pairs that have been accepted by previous correlators
			VTSession session = matchSet.getSession();
			List<VTMatchSet> matchSets = session.getMatchSets();

			monitor.initialize(matchSets.size());
			monitor.setMessage("(2/3) Building diff set (from accepted matches)");

			for (VTMatchSet ms : matchSets) {
				monitor.checkCanceled();
				monitor.incrementProgress(1);
				Collection<VTMatch> matches = ms.getMatches();
				for (VTMatch match : matches) {
					VTAssociation a = match.getAssociation();
					Pair<Address, Address> addr =
						new Pair<>(a.getSourceAddress(), a.getDestinationAddress());
					if (a.getStatus() == VTAssociationStatus.ACCEPTED &&
						a.getType() == VTAssociationType.FUNCTION &&
						srcHashMap.containsKey(addr.first) &&
						dstHashMap.containsKey(addr.second)) {
						if (ms.getProgramCorrelatorInfo().getName().equals(getName())) {
							diffSet.remove(addr);
						}
						else {
							diffSet.add(addr);
						}
					}
				}
			}
		}
		else {
			// Compare every source function with every destination function
			monitor.initialize((long) srcHashMap.size() * dstHashMap.size());
			monitor.setMessage("(2/3) Building diff set (all function pairs)");
			for (Address s : srcHashMap.keySet()) {
				monitor.checkCanceled();
				for (Address d : dstHashMap.keySet()) {
					monitor.checkCanceled();
					monitor.incrementProgress(1);
					diffSet.add(new Pair<>(s, d));
				}
			}
		}

		// Compare each function pair and create matches that pass thresholds
		monitor.initialize(diffSet.size());
		monitor.setMessage("(3/3) Computing PDiff similarity");

		for (Pair<Address, Address> addr : diffSet) {
			monitor.checkCanceled();
			monitor.incrementProgress(1);

			Function srcFunc = srcProg.getFunctionManager().getFunctionAt(addr.first);
			Function dstFunc = dstProg.getFunctionManager().getFunctionAt(addr.second);

			// Skip undefined symbols if configured
			if (symbolNamesMustMatch && ignoreUndefined) {
				if (srcFunc.getName().startsWith("FUN_")) {
					continue;
				}
			}

			// Confidence: 10.0 if symbol names match, 1.0 otherwise
			double confidenceScore = 10.0;
			if (!srcFunc.getName(true).equals(dstFunc.getName(true))) {
				confidenceScore = 1.0;
				if (symbolNamesMustMatch) {
					continue;
				}
			}
			if (confidenceScore < confidenceThreshold) {
				continue;
			}

			// Lazy-compute hashes for each function
			if (srcHashMap.get(addr.first) == null) {
				srcHashMap.replace(addr.first, bulker.hashes(srcFunc, monitor));
			}
			if (dstHashMap.get(addr.second) == null) {
				dstHashMap.replace(addr.second, bulker.hashes(dstFunc, monitor));
			}

			// Combined similarity: 95% mnemonic block-hash + 5% stack frame size
			int srcFrameSize = srcFunc.getStackFrame().getFrameSize();
			int dstFrameSize = dstFunc.getStackFrame().getFrameSize();
			double similarityScore = BasicBlockMnemonicFunctionBulker.getCombinedSimilarity(
				srcHashMap.get(addr.first), dstHashMap.get(addr.second),
				srcFrameSize, dstFrameSize);

			if (similarityScore < similarityThreshold) {
				continue;
			}

			VTScore similarity = new VTScore(similarityScore);
			VTScore confidence = new VTScore(confidenceScore);

			int sourceLength = (int) srcFunc.getBody().getNumAddresses();
			int destinationLength = (int) dstFunc.getBody().getNumAddresses();

			matchInfo.setSimilarityScore(similarity);
			matchInfo.setConfidenceScore(confidence);
			matchInfo.setSourceLength(sourceLength);
			matchInfo.setDestinationLength(destinationLength);
			matchInfo.setSourceAddress(addr.first);
			matchInfo.setDestinationAddress(addr.second);
			matchInfo.setTag(null);
			matchInfo.setAssociationType(VTAssociationType.FUNCTION);

			matchSet.addMatch(matchInfo);
		}
	}
}
