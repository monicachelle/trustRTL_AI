module debounce (
  input      clk,
  input      rst_n,
  input      btn_raw,
  output reg btn_clean
);
  reg [19:0] stable_cnt;
  reg        last;

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      stable_cnt <= 20'd0;
      last       <= 1'b0;
      btn_clean  <= 1'b0;
    end else begin
      last <= btn_raw;
      if (btn_raw != last)
        stable_cnt <= 20'd0;
      else if (stable_cnt != 20'hFFFFF)
        stable_cnt <= stable_cnt + 1'b1;
      if (stable_cnt == 20'hFFFFE)
        btn_clean <= last;
    end
  end
endmodule
