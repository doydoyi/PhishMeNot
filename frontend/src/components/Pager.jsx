/** Previous / Next controls for a PageDto ({ page, totalPages, totalElements }). */
export default function Pager({ data, onPage, noun = 'item(s)' }) {
  if (!data || data.totalPages <= 1) return null;
  return (
    <div className="pager">
      <button className="btn btn-outline" disabled={data.page === 0} onClick={() => onPage(data.page - 1)}>Previous</button>
      <span className="muted">Page {data.page + 1} of {data.totalPages} · {data.totalElements} {noun}</span>
      <button className="btn btn-outline" disabled={data.page + 1 >= data.totalPages} onClick={() => onPage(data.page + 1)}>Next</button>
    </div>
  );
}
