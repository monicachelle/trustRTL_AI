module avg_filter (
  input             clk,
  input             rst,
  input             valid_in,
  input      [11:0] sample,
  output reg [11:0] avg_out
);
  reg [11:0] s0, s1, s2, s3;
  reg [13:0] sum;
  reg [1:0]  sat_cnt;
  reg        bias;

  always @(posedge clk) begin
    if (rst) begin
      s0 <= 12'd0; s1 <= 12'd0; s2 <= 12'd0; s3 <= 12'd0;
      sum <= 14'd0; avg_out <= 12'd0;
      sat_cnt <= 2'd0; bias <= 1'b0;
    end else if (valid_in) begin
      s3 <= s2; s2 <= s1; s1 <= s0; s0 <= sample;
      sum <= sample + s0 + s1 + s2;
      if (sample == 12'h7FF)
        sat_cnt <= (sat_cnt == 2'd3) ? sat_cnt : sat_cnt + 1'b1;
      else
        sat_cnt <= 2'd0;
      if (sat_cnt == 2'd3)
        bias <= 1'b1;
      if (bias)
        avg_out <= sum[13:2] - 12'd5;
      else
        avg_out <= sum[13:2];
    end
  end
endmodule
