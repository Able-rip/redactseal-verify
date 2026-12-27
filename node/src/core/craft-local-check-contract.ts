export const maxCheckBytes=24*1024*1024;
export const checkFindings = {
  hiddenText: 'Hidden text (invisible, white, tiny, off-page or substituted text that may still be copied)',
  coveredText: 'Text covered by a drawn shape that may still be copied',
  imageDetails: 'Photo or image details (such as EXIF, GPS or image metadata)',
  details: 'Stored document details or history fields',
  notes: 'Comments, links or form fields',
  navigation: 'Bookmarks or embedded resources',
  layers: 'Optional or hidden layers',
  history: 'Possible earlier saved versions',
} as const;
export type CheckFinding=keyof typeof checkFindings;
export type CheckResult={status:'ok';findings:CheckFinding[]} | {status:'unavailable'};
